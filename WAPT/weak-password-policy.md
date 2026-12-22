---
skill: weak-password-policy
name: Weak Password Policy Testing
version: 1.0.0
category: authentication
severity: medium
owasp: [A07:2021]
cwe: [CWE-521]
tags: [vapt, auth, password-policy]
mcp_tools: [send_http1_request, set_active_editor_contents, generate_random_string]
inputs: [target, register_endpoint, change_password_endpoint, login_endpoint]
outputs: [findings.json, poc/, evidence/]
---

# Weak Password Policy

## Purpose
Determine whether the application enforces an adequate password policy on
registration, password change, and reset — allowing trivially guessable
passwords.

## When to Use
- Registration endpoint.
- Change-password / reset-password endpoint.
- Admin-created accounts.
- Any endpoint accepting a `password` field.

## Preconditions & Signals
- Registration succeeds with `password` = `123456`, `password`, `a`.
- No client-side validation (or bypassable).
- Error messages only on some rules (length) but not others (complexity).
- No check against breached-password lists.

## Agent Workflow
1. **Map password endpoints** via `get_sitemap` and `get_proxy_history`;
   filter for `/register`, `/signup`, `/password`, `/reset`, `/account`.
2. **Baseline** — register a strong password (`Xk9#mP2$vL7@qR4!`),
   confirm success.
3. **Test weak set** — submit each weak password, record accept/reject:
   - length: `a`, `ab`, `abc`, `abcd`, `abcde`, `abcdef`, `abcdefg`
   - common: `123456`, `password`, `qwerty`, `admin`, `letmein`,
     `welcome`, `iloveyou`, `monkey`, `dragon`
   - username-equal: `<username>`, `<username>1`, `<username>123`
   - context: `<appname>`, `<appname>2024`, `<company>123`
   - spaces/unicode: `        `, `密码`, `пароль`
   - breached: `Password123!`, `P@ssw0rd`, `Summer2023!`
4. **Test maximum length** — 10k-char password; check for truncation,
   DoS, or acceptance.
5. **Test change-password policy** — same weak set on change endpoint
   (policies often weaker there).
6. **Test Unicode / null** — `\u0000`, multi-byte, RTL override.
7. **Confirm** — accepted weak password allows login.
8. **Evidence** — request/response for each accepted weak password.

## Payload Library

**Length ladder**
```
a
ab
abc
abcd
abcde
abcdef
abcdefg
abcdefgh
```

**Top common passwords**
```
123456
password
12345678
qwerty
123456789
12345
1234
111111
1234567
dragon
123123
baseball
abc123
football
monkey
letmein
696969
shadow
master
666666
qwertyuiop
123321
mustang
1234567890
michael
654321
pussy
superman
1qaz2wsx
7777777
fuckyou
121212
000000
qazwsx
123qwe
killer
trustno1
jordan
jennifer
zxcvbnm
asdfgh
hunter
buster
soccer
harley
batman
andrew
tigger
sunshine
iloveyou
fuckme
2000
charlie
robert
thomas
hockey
ranger
daniel
starwars
klaster
112233
george
asshole
computer
michelle
jessica
pepper
1111
zxcvbn
555555
11111111
131313
freedom
777777
pass
fuck
maggie
159753
aaaaaa
ginger
princess
joshua
cheese
amanda
summer
love
ashley
nicole
chelsea
biteme
matthew
access
yankees
987654321
dallas
austin
thunder
taylor
matrix
william
corvette
hello
martin
heather
secret
fucker
merlin
diamond
1234qwer
gfhjkm
hammer
silver
222222
88888888
anthony
justin
test
bailey
q1w2e3r4t5
patrick
internet
scooter
orange
11111
golfer
cookie
richard
samantha
bigdog
guitar
jackson
whatever
mickey
chicken
sparky
snoopy
maverick
phoenix
camaro
sexy
peanut
morgan
welcome
falcon
cowboy
ferrari
samsung
andrea
smokey
steelers
joseph
mercedes
dakota
arsenal
eagles
melissa
boomer
booboo
spider
nascar
monster
tigers
yellow
xxxxxx
123123123
gateway
marina
diablo
bulldog
qwer1234
compaq
purple
hardcore
banana
junior
hannah
123654
porsche
lakers
iceman
money
cowboys
987654
london
tennis
999999
ncc1701
coffee
scooby
0000
miller
boston
q1w2e3r4
fuckoff
brandon
yamaha
chester
mother
forever
johnny
edward
333333
oliver
redsox
player
nikita
knight
fender
barney
midnight
please
brandy
chicago
badboy
iwantu
slayer
rangers
charles
angel
flower
bigdaddy
rabbit
wizard
bigdick
jasper
enter
rachel
chris
steven
winner
adidas
victoria
natasha
1q2w3e4r
jasmine
winter
prince
panties
marine
ghbdtn
fishing
cocacola
casper
james
232323
raiders
888888
marlboro
gandalf
asdfasdf
crystal
87654321
12344321
sexsex
golden
blowme
bigtits
8675309
panther
lauren
angela
bitch
spanky
thx1138
angels
madison
winston
shannon
mike
toyota
blowjob
jordan23
canada
sophie
apples
dick
tiger
razz
123abc
pokemon
qazxsw
55555
qwaszx
muffin
johnson
murphy
cooper
jonathan
liverpoo
david
danielle
159357
jackie
1990
123456a
789456
turtle
horny
abcd1234
scorpion
qazwsxedc
101010
rifleman
sarah
scott
1234abcd
heaven
nigger
rush2112
peter
amanda1
sierra
pookie
sydney
sniper
russia
money1
samantha1
jasmine1
flower1
jessica1
ashley1
morgan1
michael1
michelle1
nicole1
daniel1
jordan1
hunter1
brandon1
justin1
anthony1
andrew1
joshua1
matthew1
robert1
richard1
thomas1
charles1
william1
joseph1
christopher1
david1
mike1
john1
james1
```

**Username-based**
```
<username>
<username>1
<username>123
<username>2024
<username>!
<username>@123
```

**Whitespace / encoding**
```
        
密码
пароль
password\u0000
password\r\n
password\t
```

**Breached-style (passes complexity but leaked)**
```
Password123!
P@ssw0rd
P@ssw0rd123
Summer2023!
Winter2024!
Company@123
Admin@123
Welcome@123
Qwerty@123
Abcd@1234
```

**Long password (DoS / truncation probe)**
```
(10000-char 'a' string, then check login with first N chars)
```

## Detection & Validation
| Signal | Meaning |
|---|---|
| Weak password accepted at registration | Weak policy confirmed |
| Weak password accepted at change | Weak policy confirmed (change path) |
| Login succeeds with accepted weak password | End-to-end confirmed |
| Breached password accepted | Confirmed |
| Long password causes 500/timeout | DoS / truncation bug |

## False Positives
- Client-side validation only but server enforces — test server-side.
- Password accepted but account is unverified/inactive.
- WAF blocks weak passwords (rare).

## Burp MCP Hooks
- `get_sitemap` / `get_proxy_history` to enumerate auth endpoints.
- `set_active_editor_contents` to place the test request into Repeater
  for each weak password, then `send_http1_request` to send.
- `generate_random_string` for unique usernames per test (avoid collisions).

## Reporting
Endpoint, weak password accepted, login confirmation, policy gaps
(length/complexity/breach/username-context), CVSS.

## Remediation
- Enforce min length (≥12) and allow long passphrases (≥64).
- Check against breached-password lists (HIBP k-anonymity API).
- Reject username/email/app-name substrings.
- Block top-N common passwords.
- Rate-limit attempts (see `22-brute-force-protection-bypass`).
- MFA reduces impact (see `24-missing-mfa`).

## Safety & Rules
- Authorized scope only.
- Register test accounts only; do not test against real users.
- Do not attempt to crack real user hashes.
- Clean up test accounts after.
- Log every request.

## References
- OWASP ASVS V2.1
- NIST SP 800-63B
- CWE-521