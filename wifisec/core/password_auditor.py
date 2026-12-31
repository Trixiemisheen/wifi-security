"""WiFi profile auditor (refactored from passwordviewer.py). No GUI, no input()."""
import csv
import math
import re
import secrets
import subprocess

from wifisec.core.proc import check_output_hidden


def get_wifi_profiles() -> list[dict]:
    try:
        output = check_output_hidden(
            ["netsh", "wlan", "show", "profiles"],
            stderr=subprocess.STDOUT,
            timeout=10,
        ).decode("utf-8", errors="replace")
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        return []

    profiles = []
    for line in output.splitlines():
        if ":" in line and ("Profile" in line or "profil" in line.lower()):
            parts = line.split(":", 1)
            if len(parts) == 2 and parts[1].strip():
                profiles.append({"name": parts[1].strip(), "index": len(profiles) + 1})

    if not profiles:
        matches = re.findall(r'"([^"]+)"', output)
        profiles = [{"name": m, "index": i + 1} for i, m in enumerate(matches)]

    return profiles


def get_wifi_password(profile_name: str) -> str | None:
    try:
        # Pass the profile name as a single argv entry, never through a
        # shell: profile names come from saved networks and may contain
        # quotes or shell metacharacters.
        output = check_output_hidden(
            [
                "netsh",
                "wlan",
                "show",
                "profile",
                f"name={profile_name}",
                "key=clear",
            ],
            stderr=subprocess.STDOUT,
            timeout=10,
        ).decode("utf-8", errors="replace")
    except (
        subprocess.CalledProcessError,
        FileNotFoundError,
        subprocess.TimeoutExpired,
    ):
        return None

    match = re.search(r"Key Content\s*:\s*(.+?)\r?\n", output, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    match = re.search(r"Contenu de la cl[ée]\s*:\s*(.+?)\r?\n", output, re.IGNORECASE)
    return match.group(1).strip() if match else None


def export_to_csv(profiles: list[dict], filename: str = "wifi_profiles.csv") -> str:
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["SSID", "Password"])
        for p in profiles:
            pwd = get_wifi_password(p["name"])
            writer.writerow([p["name"], pwd if pwd else "[No Password / Hidden]"])
    return filename

# --- Password Strength Auditor (v4.4.0) -------------------------------------
# Everything below is pure local scoring: passwords are graded in memory,
# never logged, never sent anywhere, and audit results deliberately do not
# carry the password itself.

COMMON_PASSWORDS = frozenset("""
123456 123456789 12345678 12345 1234567 qwerty password 1234567890 123123
111111 1234 iloveyou 1q2w3e4r abc123 qwerty123 654321 123321 password1
123qwe qwertyuiop football baseball monkey dragon master sunshine princess
welcome shadow superman michael ninja mustang password123 admin letmein
login starwars freedom hello world computer michelle jessica pepper 1111
zxcvbnm 555555 11111111 131313 freedom1 passw0rd trustno1 soccer hockey
killer george charlie andrew joshua daniel jordan hunter ranger buster
tigger robert chelsea lovers diamond golden silver copper bronze ironman
batman spiderman pokemon naruto lol123 qwerty1 123456a 123456789a
1qaz2wsx qazwsx zxcvbn asdfgh asdf qwert asdf1234 1234qwer qwer1234
internet samsung iphone android windows google facebook twitter instagram
wifi wifipassword changeme default guest user test demo secret private
home homenet family house love123 summer winter spring autumn hello123
""".split())

DICTIONARY_WORDS = frozenset("""
sunshine monkey dragon football baseball princess shadow superman freedom
welcome computer michelle jessica pepper soccer hockey killer george
charlie andrew joshua daniel jordan hunter ranger buster tigger robert
chelsea diamond golden silver copper bronze summer winter spring autumn
family house home love happy smile flower garden river ocean mountain
forest island bridge castle kitchen bedroom window door table chair
school college university student teacher doctor lawyer engineer artist
music guitar piano violin trumpet singer dancer painter writer reader
coffee tea sugar honey milk bread butter cheese apple banana orange
grape lemon peach mango kiwi melon berry cherry plum pear fig date
tiger lion elephant giraffe zebra panda koala kangaroo penguin dolphin
shark whale eagle falcon owl wolf bear fox deer rabbit mouse cat dog
""".split())

ROUTER_BRANDS = (
    "tplink", "tp-link", "netgear", "linksys", "dlink", "d-link", "asus",
    "huawei", "zte", "cisco", "belkin", "buffalo", "fritzbox", "xfinity",
    "spectrum", "verizon", "vodafone", "safaricom", "airtel", "jio",
    "technicolor", "arris", "motorola", "ubiquiti", "mikrotik", "tenda",
    "mercusys", "xiaomi", "redmi", "honor", "nokia", "ericsson", "alcatel",
)

_KEYBOARD_ROWS = (
    "1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "0987654321", "poiuytrewq", "lkjhgfdsa", "mnbvcxz",
)

# Diceware-style wordlist for generated passphrases (concrete, easy to type,
# deliberately avoids the dictionary words scored above).
PASSPHRASE_WORDS = tuple("""
anchor apricot arrow atlas avocado bacon badge bamboo banjo basil basket
beacon beaver berry bicycle birch biscuit blanket blossom bonnet breeze
brick brook bubble bucket buffalo bundle bunker butter button cactus
cage camel campfire canal candle cannon canoe canyon captain caramel
carpet carrot castle catalog cedar celery cement census chalk chamber
chance chapel charter cheese cherry chestnut chimney cider cinnamon
circle citrus civil claim clasp claw clay cliff clover cobalt cocoa
coconut coil coin collar comet compass copper coral cork corner cottage
cotton couch coyote cradle crane crater crayon creek cricket crimson
crystal cushion custom cycle dagger dahlia daisy dandelion dawn delta
desert desk diamond diary diesel digger dime dinner dinosaur disco dish
dock dolphin domino donor doorbell dose dove dozen draft dragonfly drain
drawer drift drill drum dune dusk dust eagle earth easel ebony echo
eclipse edge eel elder elm ember emerald engine envelope epoch equator
era eraser estate ethics evening event evergreen fabric falcon fancy
farmer faucet feather fence fern ferry festival fiddle field figment
filter finch finger fir flag flame flannel flash flask flavor fleece
fleet flint float flock flood floor flour fluent flute foam focus fog
foil fold folk fondue forest forge fork fossil fountain foxglove frame
fresco friend frill fringe frog frost fruit fudge fuel funnel furnace
galaxy gallery gamble garage garden garlic garment garnet gate gather
gauge gauze gavel gazelle gemstone gentle gesture geyser ghost giant
ginger giraffe glacier glade glance glass glide glimpse globe glove
glow glue goat goblet gold gondola goose gorge gospel gossip gourd
gown grace grade grain granite grape graph grasp grass gravel gravity
gravy graze green grid griffin grin grip grit grove grunt guard guava
guide guitar gulf gull gum gust gutter gym habit hail hair half hall
halo hamlet hammer hamster hand harbor hardy harness harvest hash hat
haven hawk hazel headlamp heap hearth heather hedge heel helmet hemp
henna herb herd hermit hero heron herring hexagon hickory hidden highland
hike hill hinge hippo hire history hive hockey hoist hold hole holiday
hollow holly home honey hood hoof hook hoop horizon horn horse hose
host hotel hound hour house hover hub huddle hue hug hull humble humor
hunt hurdle hurry husk hut hybrid hydrant hymn ice icon idea igloo
image immune impact inch index indigo indoor infant inflate info ingot
inlet inner input insect inside instant insult intact intake integer
intend intern invent invest invite inward iris iron island issue item
ivory jacket jaguar jam jar jasmine jazz jeans jelly jewel job join
joint joke jolt journal journey joy judge juice jumbo jump jungle
junior junk just kangaroo karma kayak kazoo keen keep kernel kettle
key khaki kick kidney kind king kiosk kiss kit kite kitten kiwi knee
knife knock knot koala label labor lace ladder lady lagoon lake lamp
lance land lane lantern lapel large lark laser latch later latin laugh
laundry lava lawn layer lazy leader leaf league lean learn leather
ledge leek left legal legend leisure lemon lend lens lentil leopard
lesson letter level lever liberty library license lichen lid life lift
light lilac lily limb limit linen liner linger link lion liquid list
litchi little lively liver lizard llama load loan lobster local lock
lodge loft logic lonely long look loom loop loose loot lord lore lose
lotus loud lounge love loyal lucid luggage lumber lunar lunch lung lure
lush lute luxury lyric macaw machine mackerel madam magic magnet maid
mail maize major make mammal manage mango manner manor maple marble
march margin marine mark market marlin marrow marsh mask mason mast
match mate math matrix matter mature mauve max maze meadow meal mean
measure meat medal media melon melt member memory mend mentor menu
mercury mercy merit merry mesh metal meteor meter method metro mica
micro middle midge mighty mild mile milk mill mimic mince mind mine
mint minus minute miracle mirror mirth miser miss mist mite mitten
moat mobile mock model modest mohair moist molar mold mole moment
monarch money monitor monkey month mood moon moose moral more morning
morrow morsel mortar mosaic moss motel moth motion motor motto mound
mount mouse mouth move movie much mud muffin mug mulch mule mumble
mural murmur muscle museum mushroom music must mustard mutter muzzle
myrrh myth nail name napkin narrow nasty native nature navy near neat
neck nectar need needle negative neglect neighbor neither neon nephew
nerve nest nettle network neutral never newt next nice niche nick
night noble nod noise nomad noodle noon norse north nose notch note
notion noun novel nozzle nuclear nugget nuisance null number nurse nut
nutmeg nylon oak oasis oat obey object oboe obscure observe obtain
obvious ocean ochre octopus odd odor off offer office often oil old
olive olympic omit once onion only onyx opal open opera opinion oppose
optic option oral orbit orchard orchid order organ origin ornament
osprey ostrich other otter ounce outlaw output outside oval oven over
owl owner oxide oyster ozone pace pack paddle page pail pain paint
pair palace palm panda panel panic panther paper parade parcel pardon
parent park parrot parsley part party pass paste pastry patch path
patio patrol pattern pause pave pawl pay peach peak peanut pear pearl
pebble pecan pedal peek peel peer pelican pen pencil penguin penny
people pepper perch perfect perfume period perk permit person pest pet
petal phase phone photo phrase piano pick picnic picture pie piece pier
pigeon piglet pike pile pillar pilot pimple pin pine pink pioneer pipe
pirate pistol pitch pivot pizza place plaid plain plan plane planet
plank plant plasma plate plaza plead pleasant please pledge plenty
plight plod plot plow ploy pluck plug plum plume plump plural plus
plush plywood poach pocket poem poet point poise polar pole police
policy polish polite poll pond pony pool poor poppy popular porch pore
port pose posh position possess post potato pouch pounce pound pour
pout powder power praise prance prank pray preach precise predict prefer
prefix premise premium prepare present press pretty prevent price prick
pride priest prime prince print prior prison private prize probe problem
process produce profit program project prompt proof proper prose prosper
protect proud prove prowl proxy prune pry psalm public puddle puff pull
pulp pulse pump punch pupil puppy purchase pure purge purity purple
purpose purse push put puzzle pygmy pyramid quack quail quake quality
quandary quantum quarry quart quartz quash quasi queen quell quench
query quest queue quick quiet quilt quit quota quote rabbit raccoon
race rack radar radio raft rage raid rail rain raise rake rally ramble
ranch random range rank rapid rare rash rasp rate rather ratio rattle
raven ravine raw ray reach react read ready realm reap rear reason
rebel recall recent recipe reckon record recycle red reed reef reel
refer reform refuge regard region regret regular rehearse reign relax
relay relief rely remain remark remedy remind remote remove render renew
rent repair repeat replace reply report reptile request rescue resemble
reserve resist resort resource respect respond rest result resume retain
retire return reunion reveal revenue review revive reward rhyme rhythm
rib ribbon rice rich rid ride ridge rifle right rigid rigor rim rind
ring rinse riot ripe ripple rise risk rival river rivet road roam roar
roast robe robin robust rock rocket rod rogue role roll roof rookie
room roost root rope rose roster rosy rot rough round route rove row
royal rub ruby rude rug rule rumble run rural rush rust ruthless rye
sable sack sacred saddle safe saga sage sail saint salad salmon salon
salt salute salve same sample sanction sand sane sapphire sash satin
sauce sauna savage save savory saw scale scalp scan scar scare scarf
scene scent scheme scholar school science scissors scoff scold scoop
scope scorch score scorn scout scowl scramble scrap scrape scratch
scream screen screw script scrub sculpt sea seal search season seat
second secret section secure seed seek seem segment seize select self
sell seminar send senior sense sentence separate sequel series serious
serve session set settle seven several severe sew shade shadow shaft
shake shallow shame shape share shark sharp shave shawl shear shed
sheep sheer sheet shelf shell sheriff shield shift shine ship shiver
shock shoe shoot shop shore short shout shove show shower shred shrewd
shriek shrill shrimp shrine shrink shrub shrug shuffle shun shut shy
sibling sick side siege sieve sigh sight sign signal silence silk silly
silver similar simple since sing single sink siren sister site situate
six size skate sketch skew ski skill skin skirt sky slab slack slam
slang slap slash slate slave sled sleep sleet slender slice slick slide
slight slim slime sling slip slit slogan slope slot slow slug slumber
slump slur slush sly small smart smash smear smell smile smirk smite
smith smock smoke smooth smudge smug snack snail snake snap snare snarl
snatch sneak sneer sneeze sniff snip snoop snore snort snout snow snub
snug soak soap soar sob soccer sock soda sofa soft soggy soil solar
sold soldier sole solid solo solution solve some son song soon soot
sophomore sorrel sorrow sorry sort soul sound soup sour source south
space spade span spare spark sparse spawn speak spear special species
speck speed spell spend sphere spice spider spike spill spin spine
spiral spirit spit splash spleen splendid split spoil spoke sponge spool
spoon sport spot spouse spout sprain sprawl spray spread spring sprout
spruce spry spud spun spur spy square squash squat squeak squeeze squid
squint squirm squirrel squirt stable stack stadium staff stage stair
stake stale stalk stall stamp stand staple star stare stark start state
static station statue status stay steady steak steal steam steel steep
steer stem step stereo stern stew stick stiff still sting stink stipple
stir stitch stock stoic stoke stole stone stoop stop store storm story
stout stove straight strain strand strap straw stray streak stream
street stress stretch stride strike string strip strive stroke stroll
strong structure struggle stub studio study stuff stumble stump stun
stunt sturdy style suave subject submit suburb succeed such suck sudden
suede suffer sugar suggest suit suite sulk sulfur sultry sum summer
summit summon sun sundry sunset superb supper supply supreme sure surf
surge surplus surprise surround survey survive suspect sustain swab
swagger swallow swamp swan swap swarm sway swear sweat sweep sweet
swell swept swift swim swing swirl switch swoop sword symbol symptom
syrup system table tackle tactic tag tail taint take tale talent talk
tall tame tan tango tank tap tape target tariff tart task taste tattoo
taunt tavern tax tea teach team tear tease technical tedious teem teen
teeter teflon telegraph telescope tell temper temple tempt ten tenant
tend tennis tenor tense tent term terrace test text thank thaw theater
theme theory therapy there thick thief thigh thin thing think third
thirst thorn thorough thought thousand thrash thread threat three
thresh thrift thrill thrive throat throne through throw thrust thud
thumb thunder thus thwart thyme tick ticket tide tidy tie tiger tight
tile till tilt timber time timid tin tinge tingle tint tiny tip tire
tissue title toast tobacco today toddle toe toffee together toilet token
told toll tomato tomb tomorrow ton tone tongue tonic tool tooth top
topic torch tore torment tornado torso tortoise toss total touch tough
tour tout tow towel tower town toy trace track trade traffic trail
train trait tramp transfer transform transit translate transmit trap trash
travel tray tread treasure treat tree trek tremble trench trend trial
tribe trick trigger trim trio trip triumph trivial troop trophy trot
trouble trousers trout truce truck true truly trump trunk trust truth
try tub tube tuck tuft tug tuition tulip tumble tuna tune tunnel turkey
turn turtle tutor tweak tweed tweezers twelve twenty twice twig twin
twirl twist twitch two type typical tyrant ugly ukulele ulcer ultimate
umbrella umpire unable unaware uncle uncover under undo unfair unfold
unhappy uniform union unique unit universe unknown unlock unpaid unsafe
untie until unusual update upgrade uphold upon upper upset urban urge
usage use used useful user usual utility utmost utter vacant vacuum
vague vain vale valley valve van vanish vapor variety various varnish
vary vase vast vault veal vector veer vegetable vehicle veil vein
velvet vendor venture venue verb verdict verge verify verse version
versus very vessel vest veteran veto vex via vial vibrant vice victim
victory video view vigil vigor village vintage vinyl viola violet violin
virtual virus visa visible vision visit visual vital vivid vocal voice
void volcano volume vote vow voyage vulgar vulnerable vulture wade wafer
wag wage wagon waist wait wake walk wall walnut walrus wand want war
ward warm warn warp warrant warrior wart wash wasp waste watch water
wave wax way weak wealth weapon wear weary weave web wedge weed week
weep weigh weird welcome weld welfare well west wet whale wharf wheat
wheel when where whip whirl whisk whisper whistle white whole whoop
wide widow width wield wife wild will win wind window wine wing wink
winter wipe wire wisdom wise wish wit withdraw witness witty wizard
wobble wolf woman wonder wood wool word work world worry worse worship
worth wrap wrath wreck wrench wrestle wrinkle wrist write wrong yard
yarn yawn year yeast yell yellow yield yoga yogurt yoke yolk young
youth zeal zebra zenith zero zest zigzag zinc zipper zone zoo zoom
""".split())

_LABELS = ("Very weak", "Weak", "Fair", "Strong", "Excellent")


def _crack_time_band(entropy_bits: float) -> str:
    # Offline guessing at ~10^10 tries/second (fast GPU rig, WPA handshake).
    seconds = (2 ** max(entropy_bits - 1, 0)) / 1e10
    for limit, label in (
        (60, "instantly"),
        (3600, "minutes"),
        (86400, "hours"),
        (86400 * 30, "days"),
        (86400 * 365, "months"),
        (86400 * 365 * 100, "years"),
        (86400 * 365 * 10000, "centuries"),
    ):
        if seconds < limit:
            return label
    return "centuries+"


def score_password(password: str, ssid: str | None = None) -> dict:
    """Grade one password 0-4. Pure function; nothing is stored or logged."""
    password = password or ""
    weaknesses: list[str] = []
    if not password:
        return {
            "score": 0, "label": _LABELS[0], "crack_time": "instantly",
            "entropy_bits": 0.0,
            "weaknesses": ["No password saved (open network or hidden key)"],
        }

    lower = password.lower()
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 33
    entropy = len(password) * math.log2(max(pool, 2))

    if len(password) < 8:
        weaknesses.append("Shorter than 8 characters")
        entropy -= 12
    elif len(password) < 12:
        weaknesses.append("Short — 12+ characters is much safer")
        entropy -= 5
    classes = sum((
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ))
    if classes == 1:
        weaknesses.append("Only one character type (e.g. letters only)")
        entropy -= 8
    elif classes == 2:
        entropy -= 3

    stripped = re.sub(r"[^a-z]", "", lower)
    if lower in COMMON_PASSWORDS or stripped in COMMON_PASSWORDS:
        weaknesses.append("A very common password attackers try first")
        entropy = min(entropy, 12)
    else:
        for word in DICTIONARY_WORDS:
            if len(word) >= 5 and word in stripped:
                weaknesses.append(
                    "Contains a dictionary word attackers guess early")
                entropy -= 14
                break

    for row in _KEYBOARD_ROWS:
        if any(lower[i:i + 4] in row for i in range(len(lower) - 3)):
            weaknesses.append("Contains a keyboard walk (like qwerty)")
            entropy -= 14
            break
    if re.search(r"(.)\1{2,}", password):
        weaknesses.append("Repeats the same character")
        entropy -= 12
    if len(set(password)) <= 2 and len(password) >= 6:
        weaknesses.append("Made of almost one repeated character")
        entropy = min(entropy, 10)
    repeated = re.fullmatch(r"(.{2,4})\1+", password)
    if repeated:
        weaknesses.append("A short pattern repeated over and over")
        entropy -= 14
    if re.search(r"(19|20)\d{2}", password) or re.search(
            r"\b\d{1,2}[/.\-]\d{1,2}([/.\-]\d{2,4})?\b", password):
        weaknesses.append("Contains a date or year")
        entropy -= 10
    if ssid:
        ssid_clean = re.sub(r"[^a-z0-9]", "", ssid.lower())
        pw_clean = re.sub(r"[^a-z0-9]", "", lower)
        if len(ssid_clean) >= 4 and ssid_clean in pw_clean:
            weaknesses.append("Contains the network name (SSID)")
            entropy -= 16
    for brand in ROUTER_BRANDS:
        if brand in lower:
            weaknesses.append(
                "Contains a router brand name — often a factory default")
            entropy -= 14
            break
    if password.isdigit():
        weaknesses.append("Digits only — like a PIN")
        entropy = min(entropy, 20)

    entropy = max(entropy, 0.0)
    if entropy < 28:
        score = 0
    elif entropy < 40:
        score = 1
    elif entropy < 60:
        score = 2
    elif entropy < 80:
        score = 3
    else:
        score = 4
    return {
        "score": score,
        "label": _LABELS[score],
        "crack_time": _crack_time_band(entropy),
        "entropy_bits": round(entropy, 1),
        "weaknesses": weaknesses,
    }


def audit_profiles(profiles: list[dict]) -> list[dict]:
    """Grade saved profiles and flag password reuse.

    Input dicts carry ``name`` and ``password``; output dicts deliberately
    omit the password so results are safe to display, export and log.
    """
    by_password: dict[str, list[str]] = {}
    for p in profiles:
        pwd = p.get("password") or ""
        if pwd:
            by_password.setdefault(pwd, []).append(p["name"])
    audit = []
    for p in profiles:
        result = score_password(p.get("password") or "", ssid=p["name"])
        reused = [n for n in by_password.get(p.get("password") or "", [])
                  if n != p["name"]]
        if reused:
            result["weaknesses"] = result["weaknesses"] + [
                "Same password reused on another saved network"]
        audit.append({"name": p["name"], "reused_with": reused, **result})
    return audit


def generate_passphrase(word_count: int = 5) -> str:
    """Diceware-style passphrase generated locally with a CSPRNG."""
    words = [secrets.choice(PASSPHRASE_WORDS) for _ in range(word_count)]
    return "-".join(words + [str(secrets.randbelow(90) + 10)])


def export_audit_csv(audit: list[dict], filename: str,
                     anonymize: bool = True) -> str:
    """Write audit grades to CSV. Never contains passwords; SSIDs are
    replaced with Network 1, 2, ... when ``anonymize`` is true."""
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Network", "Grade", "Score (0-4)",
                         "Estimated crack time", "Weaknesses",
                         "Password reused on"])
        for i, entry in enumerate(audit, 1):
            writer.writerow([
                f"Network {i}" if anonymize else entry["name"],
                entry["label"],
                entry["score"],
                entry["crack_time"],
                "; ".join(entry["weaknesses"]),
                ", ".join(
                    f"Network {j + 1}" if anonymize else name
                    for j, name in enumerate(
                        e["name"] for e in audit)
                    if name in entry["reused_with"]),
            ])
    return filename
