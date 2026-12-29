use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordGenMode {
    Random,
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordGenOptions {
    pub mode: PasswordGenMode,
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
    pub words: usize,
    pub separator: char,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            mode: PasswordGenMode::Random,
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            words: 5,
            separator: '-',
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrengthLevel {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

impl StrengthLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::VeryWeak => "Very weak",
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Strong => "Strong",
            Self::VeryStrong => "Very strong",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PasswordStrength {
    pub bits: f64,
    pub score: StrengthLevel,
    pub ratio: f64,
    pub label: &'static str,
}

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWER_NO_AMB: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_NO_AMB: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const DIGITS_NO_AMB: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|:;,.<>?/";

pub fn generate_password(opts: &PasswordGenOptions) -> Zeroizing<String> {
    match opts.mode {
        PasswordGenMode::Random => generate_random(opts),
        PasswordGenMode::Passphrase => generate_passphrase(opts),
    }
}

fn generate_random(opts: &PasswordGenOptions) -> Zeroizing<String> {
    let mut pools: Vec<&[u8]> = Vec::new();
    if opts.lowercase {
        pools.push(if opts.exclude_ambiguous {
            LOWER_NO_AMB
        } else {
            LOWER
        });
    }
    if opts.uppercase {
        pools.push(if opts.exclude_ambiguous {
            UPPER_NO_AMB
        } else {
            UPPER
        });
    }
    if opts.digits {
        pools.push(if opts.exclude_ambiguous {
            DIGITS_NO_AMB
        } else {
            DIGITS
        });
    }
    if opts.symbols {
        pools.push(SYMBOLS);
    }
    if pools.is_empty() {
        pools.push(LOWER);
        pools.push(DIGITS);
    }

    let length = opts.length.clamp(8, 128).max(pools.len());
    let mut all_chars: Vec<u8> = Vec::new();
    for p in &pools {
        all_chars.extend_from_slice(p);
    }

    let mut rng = OsRng;
    let mut out: Vec<u8> = Vec::with_capacity(length);
    // Guarantee at least one character from each enabled class.
    for pool in &pools {
        let idx = rng.gen_range(0..pool.len());
        out.push(pool[idx]);
    }
    while out.len() < length {
        let idx = rng.gen_range(0..all_chars.len());
        out.push(all_chars[idx]);
    }
    out.shuffle(&mut rng);

    let s = String::from_utf8(out).unwrap_or_default();
    Zeroizing::new(s)
}

fn generate_passphrase(opts: &PasswordGenOptions) -> Zeroizing<String> {
    let word_count = opts.words.clamp(4, 10);
    let mut rng = OsRng;
    let mut parts: Vec<String> = Vec::with_capacity(word_count);

    for _ in 0..word_count {
        let w = WORDLIST[rng.gen_range(0..WORDLIST.len())];
        if opts.capitalize {
            let mut chars = w.chars();
            let cap = match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            };
            parts.push(cap);
        } else {
            parts.push(w.to_string());
        }
    }

    if opts.include_number && !parts.is_empty() {
        let pos = rng.gen_range(0..parts.len());
        let num = rng.gen_range(10..1000);
        parts[pos].push_str(&num.to_string());
    }

    let sep = opts.separator.to_string();
    Zeroizing::new(parts.join(&sep))
}

pub fn evaluate_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            bits: 0.0,
            score: StrengthLevel::VeryWeak,
            ratio: 0.0,
            label: StrengthLevel::VeryWeak.label(),
        };
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_unicode = false;
    let mut unique_chars = std::collections::HashSet::new();

    for ch in password.chars() {
        unique_chars.insert(ch);
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_ascii_punctuation() || ch == ' ' {
            has_symbol = true;
        } else {
            has_unicode = true;
        }
    }

    let mut pool = 0usize;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 33;
    }
    if has_unicode {
        pool += 100;
    }
    let pool = pool.max(1) as f64;
    let len = password.chars().count() as f64;

    let mut bits = len * pool.log2();

    // Penalize low uniqueness (repeated characters like "aaaaaaaa").
    let unique_ratio = (unique_chars.len() as f64) / len;
    if unique_ratio < 0.6 {
        bits *= (unique_ratio / 0.6).max(0.25);
    }

    // Penalize sequential runs (abc, 123, zyx).
    let chars: Vec<char> = password.chars().collect();
    let mut seq_runs = 0usize;
    for w in chars.windows(3) {
        let a = w[0] as i64;
        let b = w[1] as i64;
        let c = w[2] as i64;
        if (b - a == 1 && c - b == 1) || (a - b == 1 && b - c == 1) || (a == b && b == c) {
            seq_runs += 1;
        }
    }
    bits = (bits - (seq_runs as f64) * 6.0).max(0.0);

    // Penalize well-known weak words/patterns.
    let lower = password.to_ascii_lowercase();
    const WEAK_PATTERNS: &[&str] = &[
        "password",
        "contrase",
        "123456",
        "qwerty",
        "admin",
        "letmein",
        "welcome",
        "blockpass",
        "000000",
        "111111",
    ];
    for pat in WEAK_PATTERNS {
        if lower.contains(pat) {
            bits *= 0.45;
            break;
        }
    }

    let score = if bits < 28.0 {
        StrengthLevel::VeryWeak
    } else if bits < 45.0 {
        StrengthLevel::Weak
    } else if bits < 65.0 {
        StrengthLevel::Fair
    } else if bits < 85.0 {
        StrengthLevel::Strong
    } else {
        StrengthLevel::VeryStrong
    };

    PasswordStrength {
        bits,
        score,
        ratio: (bits / 100.0).clamp(0.0, 1.0),
        label: score.label(),
    }
}

/// Curated unique ASCII English wordlist (>9.2 bits of CSPRNG entropy per word).
pub const WORDLIST: &[&str] = &[
    "acorn", "active", "actor", "adagio", "admire", "adobe", "aerial", "agate",
    "agile", "alder", "alert", "algae", "alley", "almond", "alpaca", "alpine",
    "amber", "anchor", "angel", "angle", "ankle", "anthem", "anvil", "apex",
    "apollo", "apple", "apron", "arbor", "arcade", "archer", "arctic", "arena",
    "argon", "armor", "aroma", "arrow", "aspen", "asset", "atlas", "atom",
    "attic", "audio", "august", "aurora", "autumn", "avatar", "avenue", "azure",
    "badge", "badger", "bagel", "bakery", "ballet", "ballot", "bamboo", "banjo",
    "banner", "banter", "barley", "barrel", "basalt", "basket", "beacon", "beagle",
    "beaker", "beaver", "belfry", "bellow", "berry", "beryl", "bison", "blade",
    "bliss", "blizzard", "bloom", "blossom", "bobcat", "bonfire", "bonnet", "bonsai",
    "border", "boulder", "bounty", "branch", "brandy", "brass", "breeze", "bridge",
    "bridle", "bright", "bronze", "brook", "bubble", "bucket", "buckle", "budget",
    "buffer", "bugle", "bundle", "bunker", "burlap", "butter", "button", "bypass",
    "cabin", "cable", "cactus", "cadet", "calico", "camel", "camera", "campus",
    "canal", "canary", "candle", "candy", "canoe", "canon", "canopy", "canvas",
    "canyon", "caper", "carbon", "cargo", "carpet", "carrot", "carton", "carve",
    "castle", "casual", "cavern", "cedar", "celery", "cellar", "cement", "center",
    "cereal", "chalk", "chance", "chapel", "charm", "chart", "chasm", "cherry",
    "chess", "chime", "chisel", "chorus", "chrome", "cider", "cinder", "cinema",
    "cipher", "circle", "circus", "citron", "citrus", "civic", "clasp", "clause",
    "clever", "cliff", "climax", "clinic", "cloak", "clock", "clover", "cobalt",
    "cobra", "cocoa", "coffee", "collar", "colony", "column", "comet", "comic",
    "comma", "compass", "condor", "conifer", "consul", "cookie", "copper", "coral",
    "cordial", "cornet", "corona", "cosmic", "cosmos", "cotton", "cougar", "county",
    "coupon", "course", "cradle", "craft", "crane", "crater", "crayon", "creek",
    "crest", "cricket", "crimson", "crisp", "crocus", "crown", "cruise", "crumb",
    "crystal", "cubit", "cuckoo", "cupola", "curate", "curfew", "curlew", "custom",
    "dagger", "dahlia", "dairy", "daisy", "damask", "dancer", "dapple", "daring",
    "datum", "deacon", "debate", "decade", "decent", "decree", "delta", "deluge",
    "denim", "dental", "depot", "desert", "design", "detail", "device", "diadem",
    "dial", "dialog", "diamond", "diesel", "digest", "digit", "diner", "dinghy",
    "diode", "dipole", "direct", "discus", "diver", "divine", "docile", "docker",
    "doctor", "dodger", "dogma", "dolmen", "dollar", "domain", "domino", "donate",
    "donkey", "dorsal", "dosage", "double", "dragon", "drape", "drawer", "dream",
    "drift", "drizzle", "drone", "droplet", "druid", "drum", "dryad", "duchy",
    "duel", "duet", "dune", "duplex", "durian", "duster", "dynamo", "eagle",
    "earl", "earth", "easel", "easter", "ebony", "echo", "eddy", "edible",
    "edict", "editor", "effort", "egret", "elder", "elect", "elicit", "elixir",
    "elm", "elude", "ember", "emblem", "emerge", "empire", "enable", "enamel",
    "encore", "ending", "endow", "energy", "engine", "enigma", "enlist", "enormous",
    "enrich", "enroll", "ensign", "ensure", "entity", "entry", "envoy", "enzyme",
    "epic", "epoch", "equal", "equine", "equity", "eraser", "ermine", "errand",
    "escape", "escort", "estate", "etch", "ether", "ethic", "etude", "eulogy",
    "eureka", "evade", "event", "everglade", "evoke", "evolve", "exact", "exalt",
    "fable", "fabric", "facade", "facet", "factor", "falcon", "fallow", "family",
    "fanfare", "famous", "fathom", "faucet", "fauna", "favor", "feather", "fedora",
    "feline", "fender", "fennel", "ferret", "ferry", "festive", "fiddle", "field",
    "fiesta", "figment", "figure", "fillet", "filter", "finale", "finch", "finder",
    "finery", "finger", "finish", "fiord", "firefly", "fiscal", "fisher", "flagon",
    "flame", "flange", "flannel", "flash", "flask", "fleece", "fleet", "flicker",
    "flight", "flint", "flock", "flora", "floral", "floret", "flounder", "flower",
    "fluent", "fluffy", "flute", "focus", "fodder", "foible", "folder", "foliage",
    "gadget", "galaxy", "galley", "gallon", "gallop", "gambit", "gander", "garage",
    "garden", "garlic", "garnet", "garret", "garter", "gasket", "gather", "gaucho",
    "gazebo", "gazelle", "gecko", "geisha", "gelato", "gemini", "gender", "genius",
    "gentle", "geode", "gerbil", "geyser", "gibbon", "giggle", "gilded", "gimbal",
    "ginger", "ginkgo", "giraffe", "girder", "glacier", "glade", "glance", "glider",
    "glimmer", "glint", "globe", "glory", "glossy", "glove", "goblet", "goblin",
    "goggle", "golden", "golem", "gondola", "gopher", "gospel", "gourmet", "gothic",
    "habit", "halcyon", "halibut", "hamlet", "hammer", "hammock", "hamper", "handle",
    "hangar", "harbor", "harpy", "harvest", "hazard", "hazel", "hearth", "heather",
    "helium", "helmet", "hemlock", "herald", "herbal", "hermit", "heron", "hickory",
    "hiker", "hilltop", "hobby", "hockey", "hollow", "homage", "honest", "honey",
    "horizon", "hornet", "hostel", "hound", "humble", "humor", "hurdle", "hybrid",
    "ibis", "icicle", "ideal", "idiom", "igloo", "ignite", "iguana", "image",
    "impala", "import", "impose", "income", "index", "indigo", "indoor", "infant",
    "influx", "ingot", "inland", "inlet", "input", "insect", "insert", "inside",
    "intact", "intent", "invert", "invest", "invite", "iodine", "ionize", "island",
    "islet", "ivory", "jacket", "jade", "jaguar", "jasper", "jaunt", "javelin",
    "jersey", "jester", "jigsaw", "jockey", "jovial", "jubilee", "juniper", "juror",
    "kabob", "kayak", "kelp", "kennel", "kernel", "kettle", "keypad", "khaki",
    "kiosk", "kitten", "kiwi", "knight", "koala", "kudos", "label", "labor",
    "ladder", "ladle", "lagoon", "lambda", "lancer", "lantern", "lapel", "larch",
    "larder", "lark", "laser", "lasso", "latch", "laurel", "lavish", "leader",
    "legacy", "legend", "lemon", "lemur", "lentil", "leopard", "letter", "level",
];
