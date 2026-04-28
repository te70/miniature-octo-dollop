# 🔴 Custom C2 Framework — Educational Red Team Infrastructure

> A fully documented, ground-up implementation of a Command and Control framework built for understanding how adversary infrastructure works internally. Three components: a FastAPI team server, a Python implant with encrypted communications, and a rich operator console — all wired together with AES-256-GCM encryption over an ECDH key exchange.

![Status](https://img.shields.io/badge/Status-Educational%20Lab%20Only-red?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square&logo=python)
![FastAPI](https://img.shields.io/badge/Server-FastAPI-009688?style=flat-square&logo=fastapi)
![Crypto](https://img.shields.io/badge/Crypto-AES--256--GCM%20%2B%20ECDH-orange?style=flat-square)
![PyInstaller](https://img.shields.io/badge/Build-PyInstaller-purple?style=flat-square)

---

## ⚠️ Legal and Ethical Notice

**This project exists solely for education in isolated lab environments.**

Never deploy this framework against systems you do not own or have explicit written authorisation to test. Every component — the server, the implant, and the console — must run on machines you control, on a network with no connection to production systems or the internet.

This project was built to understand how commercial C2 frameworks work internally — not to conduct unauthorised access. The same principles that make this educational are the ones that make unauthorised use illegal under the Computer Misuse and Cybercrimes Act (Kenya), the Computer Fraud and Abuse Act (USA), and equivalent legislation globally.

---

## 🎯 Why Build a C2 From Scratch?

Commercial C2 frameworks like Cobalt Strike, Sliver, and Havoc are powerful but opaque. Red team practitioners who rely on them without understanding their internals cannot:

- Explain to a blue team *why* a technique evades a specific detection
- Modify tool behaviour when a defender tunes a signature to catch the default
- Build custom capabilities for unique engagement requirements
- Write detection rules that catch the underlying technique, not just the tool

Building a C2 framework from scratch forces you to understand every layer — the key exchange, the protocol design, the evasion mechanics, and the detection opportunities. This project is that exercise, fully documented.

---

## 🗺️ Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   LAB ENVIRONMENT ONLY                   │
│                                                         │
│  ┌──────────────┐    ┌──────────────┐                  │
│  │   OPERATOR   │    │  TEAM SERVER │                  │
│  │   CONSOLE    │───▶│  (FastAPI)   │                  │
│  │  (Click/Rich)│◀───│  Port 8443   │                  │
│  └──────────────┘    └──────┬───────┘                  │
│                             │                           │
│                    ECDH Key Exchange                     │
│                    AES-256-GCM Encrypted                 │
│                    Sleep Jitter                          │
│                    Task Queue Pattern                    │
│                             │                           │
│                      ┌──────▼───────┐                  │
│                      │   IMPLANT    │                  │
│                      │  Python Agent│                  │
│                      │  PyInstaller │                  │
│                      │  Executable  │                  │
│                      └─────────────┘                   │
└─────────────────────────────────────────────────────────┘
```

---

## 🔐 Cryptography Design

This project implements a two-layer encryption architecture:

### Layer 1 — ECDH Key Exchange (Registration)
When an implant first contacts the server, both parties perform an **X25519 Elliptic Curve Diffie-Hellman** key exchange. Each generates a keypair independently. Only public keys cross the network. Both sides independently compute the same shared secret — the actual AES key never appears in transit.

```
Implant:  generate (priv_i, pub_i)
Server:   generate (priv_s, pub_s)

Implant sends pub_i → Server
Server sends pub_s → Implant

Implant computes: AES_KEY = HKDF(ECDH(priv_i, pub_s))
Server computes:  AES_KEY = HKDF(ECDH(priv_s, pub_i))

Both arrive at the same key. The key never crossed the wire.
```

**HKDF** (HMAC-based Key Derivation Function) is applied to the raw ECDH output before using it as an AES key — raw ECDH output is not uniformly random and must not be used directly as a symmetric key.

### Layer 2 — AES-256-GCM (All Subsequent Communication)
Every check-in, task delivery, and result submission is encrypted with **AES-256 in GCM (Galois/Counter Mode)**. GCM provides:

- **Confidentiality** — the ciphertext reveals nothing about the plaintext
- **Integrity** — any modification to the ciphertext is detected and rejected
- **Authenticity** — proves the message came from someone with the correct key

Each message uses a fresh cryptographically random 12-byte nonce (96-bit, as recommended for GCM). Nonce reuse with the same key would be catastrophic — `os.urandom(12)` ensures this never happens.

---

## 📁 Project Structure

```
c2-framework/
├── server/
│   ├── main.py              # FastAPI team server — all endpoints
│   ├── database.py          # SQLite session and task storage
│   ├── models.py            # SQLAlchemy ORM models
│   └── auth.py              # Operator API key verification
├── implant/
│   ├── agent.py             # The implant agent — check-in loop
│   └── build.sh             # PyInstaller compilation script
├── console/
│   └── console.py           # Operator CLI (Click + Rich)
└── shared/
    └── crypto.py            # Shared crypto utilities (all three components)
```

---

## ⚙️ How Each Component Works

### Team Server (`server/main.py`)
A FastAPI application exposing six endpoints:

| Endpoint | Method | Purpose |
|---|---|---|
| `/register` | POST | Implant first contact — ECDH key exchange |
| `/checkin/{id}` | POST | Implant polls for tasks (encrypted) |
| `/result/{id}` | POST | Implant submits task output (encrypted) |
| `/sessions` | GET | Operator lists active sessions |
| `/task/{id}` | POST | Operator queues a command |
| `/tasks/{id}` | GET | Operator views task history and results |

Operator endpoints require an `X-API-Key` header. Implant endpoints authenticate implicitly via the encrypted payload — only an implant with the correct AES key can produce a valid GCM ciphertext.

### Implant (`implant/agent.py`)
A minimal Python agent that:

1. **Generates a session ID** — UUID persisted to disk for session continuity across restarts
2. **Registers** — performs ECDH key exchange, derives AES session key
3. **Loops** — check in → retrieve tasks → execute tasks → submit results → sleep with jitter
4. **Handles failures** — exponential backoff on communication failure, up to 300 seconds

**Sleep jitter** is implemented as `base_sleep ± (base_sleep × 0.30)` — a 30% jitter factor. With a 30-second base interval, the implant actually sleeps between 21 and 39 seconds. This disrupts beaconing detection, which uses statistical analysis of NetFlow data to identify regular periodic connections.

**Task execution** uses `subprocess.run()` with `shell=True` and a 30-second timeout. A hung command does not block future check-ins.

### Operator Console (`console/console.py`)
A Rich/Click CLI with three commands:

```bash
# List active sessions
python console.py --key API_KEY sessions

# Interact with a session (interactive shell)
python console.py --key API_KEY interact SESSION_PREFIX

# At the prompt:
c2 user@hostname > whoami
c2 user@hostname > ipconfig
c2 user@hostname > tasks    # view task history
c2 user@hostname > results  # view latest output
c2 user@hostname > exit
```

Results are polled automatically after each command — the console waits up to 90 seconds for the implant's next check-in and displays the output when it arrives.

---

## 🛠️ Setup and Installation

### Requirements
```bash
pip install fastapi uvicorn sqlalchemy cryptography \
    requests rich click pyinstaller pydantic
```

### Run the Team Server
```bash
cd c2-framework
uvicorn server.main:app --host 0.0.0.0 --port 8443

# Copy the API key printed on startup
```

### Run the Implant (Python — for testing)
```bash
# In a second terminal
python implant/agent.py
```

### Use the Operator Console
```bash
python console/console.py --key YOUR_API_KEY sessions
python console/console.py --key YOUR_API_KEY interact SESSION_ID_PREFIX
```

### Compile the Implant to an Executable
```bash
pyinstaller \
    --onefile \
    --noconsole \
    --name agent \
    implant/agent.py

# Binary at: dist/agent (Linux/Mac) or dist/agent.exe (Windows)
```

---

## 🔬 Testing the Crypto Module

Run this before testing the full stack — verifies the key exchange, encryption, decryption, and tamper detection all work correctly:

```bash
python -c "
from shared.crypto import generate_keypair, derive_shared_secret, encrypt, decrypt
import json

# ECDH key exchange
priv_a, pub_a = generate_keypair()
priv_b, pub_b = generate_keypair()
key_a = derive_shared_secret(priv_a, pub_b)
key_b = derive_shared_secret(priv_b, pub_a)

assert key_a == key_b
print('[+] ECDH key exchange: PASS')

# Encrypt / decrypt round trip
msg = json.dumps({'task_id': 'abc', 'command': 'whoami'})
ct = encrypt(msg, key_a)
assert decrypt(ct, key_b) == msg
print('[+] AES-256-GCM round trip: PASS')

# Tamper detection
import base64
t = dict(ct)
raw = base64.b64decode(t['ciphertext'])
t['ciphertext'] = base64.b64encode(bytes([raw[0] ^ 0xFF]) + raw[1:]).decode()
try:
    decrypt(t, key_b)
    print('[-] Tamper detection: FAIL')
except Exception:
    print('[+] Tamper detection: PASS')
"
```

---

## 🔵 Blue Team Perspective — Detection Opportunities

Building this framework from scratch reveals exactly where defenders can catch it. These are the detection opportunities this implementation leaves open:

| Layer | What Leaks | Detection Method |
|---|---|---|
| Network | Regular periodic connections even with jitter | NetFlow beaconing analysis with statistical models |
| TLS | Self-signed certificate, non-standard cipher suites | Certificate transparency monitoring, JA3 fingerprinting |
| HTTP | Consistent URI patterns, static User-Agent | HTTP proxy log analysis, User-Agent anomaly detection |
| Host | PyInstaller executable structure on disk | YARA rules for PyInstaller PE signatures |
| Host | `subprocess` spawning `cmd.exe`/`bash` from unusual parent | Sysmon EventID 1 (Process Create) with parent-child analysis |
| Host | Outbound connections from non-browser processes | EDR network telemetry, unusual process network activity |
| Memory | Python interpreter in memory, decrypted task strings | Memory forensics, string scanning in process memory |

**The lesson:** Encryption hides the *content* of communications — it does not hide the *pattern, timing, certificate, or host behaviour* of the implant. A well-tuned EDR catches this framework on multiple layers even though all communication is encrypted.

---

## 📚 What This Project Teaches

**Cryptographic engineering** — Implementing ECDH + HKDF + AES-GCM yourself, handling nonces correctly, and seeing the GCM authentication tag reject tampered ciphertext teaches cryptography in a way no textbook does.

**C2 protocol design** — The check-in/task queue pattern, registration handshake, and sleep jitter are the same patterns used in Cobalt Strike, Sliver, and Havoc. Their source code becomes readable after building your own.

**Evasion mechanics** — Understanding *why* jitter disrupts beaconing detection (NetFlow statistical analysis) rather than just *that* it does changes how you approach both offensive and defensive tool design.

**Purple team thinking** — Building the offensive tool and then listing every detection opportunity is the most direct path to understanding the attacker/defender relationship at a technical level.

---

## 🔗 Further Reading

- [Sliver C2 Framework (open source)](https://github.com/BishopFox/sliver) — production-grade open source C2 for comparison
- [C2 Matrix](https://www.thec2matrix.com) — comprehensive comparison of C2 frameworks
- [Malleable C2 Profiles](https://github.com/Cobalt-Strike/Malleable-C2-Profiles) — examples of communication profile design
- [MITRE ATT&CK — Command and Control](https://attack.mitre.org/tactics/TA0011/) — tactic documentation
- [Python cryptography library docs](https://cryptography.io/en/latest/) — reference for all crypto primitives used

---



> *Part of a red team engineering portfolio. Built to learn, documented to teach.*