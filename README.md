# RSA Cryptosystem — Streamlit Demonstration

An interactive educational application demonstrating RSA key generation, RSA-OAEP encryption/decryption, RSA-PSS digital signatures, and the mathematics of textbook RSA.

## Features
- Generate 2048-, 3072-, or 4096-bit RSA key pairs using `cryptography`.
- Inspect key size, public exponent, and SHA-256 public-key fingerprint.
- View and download PEM-encoded public and private keys.
- Encrypt short UTF-8 messages with RSA-OAEP (SHA-256 / MGF1-SHA-256).
- Decrypt Base64 ciphertext using the matching private key.
- Sign messages with RSA-PSS (SHA-256) and verify signatures.
- Explore a small textbook RSA example using selectable prime numbers.
- Review security notes, limitations, and standards references.

## Files
- `app.py` — Streamlit application.
- `requirements.txt` — dependencies.
- `README.md` — setup and usage guide.
- `RSA_Cryptosystem_App_Documentation.docx` — comprehensive application documentation.

## Requirements
Python 3.9 or later is recommended.

## Installation
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
```

## Run
```bash
streamlit run app.py
```
Open the local URL printed by Streamlit, usually `http://localhost:8501`.

## Suggested demonstration
1. Generate a 2048-bit key pair.
2. Inspect and download the public key; treat the private key as confidential.
3. Encrypt a short message and decrypt the resulting Base64 ciphertext.
4. Sign a message and verify the signature.
5. Modify one character in the message and verify again.
6. Explore the example with p = 61 and q = 53.
7. Discuss why raw textbook RSA is insecure and why padding is essential.

## Cryptographic parameters
- Public exponent: `65537`
- RSA modulus sizes: `2048`, `3072`, `4096` bits
- Encryption: RSAES-OAEP with SHA-256 and MGF1-SHA-256
- Signatures: RSASSA-PSS with SHA-256 and MGF1-SHA-256
- Private-key serialization: PEM / PKCS#8
- Public-key serialization: PEM / SubjectPublicKeyInfo
- Ciphertext and signatures are displayed as Base64 text.

## Security warning
This is a classroom demonstration, not a production cryptographic service. The private key is held in Streamlit session state and exported without password-based encryption. Do not enter sensitive information or use this app to protect real secrets.

RSA-OAEP has a strict message-size limit. For large data, use hybrid encryption: protect the data with an authenticated symmetric cipher such as AES-GCM, then encrypt the short symmetric key with RSA-OAEP. Production systems also require secure key storage, authenticated public-key distribution, certificate validation where applicable, access controls, rotation, and operational review.

The small-number explorer is unpadded textbook RSA with tiny primes and is strictly for mathematical illustration.

## References
- RFC 8017, PKCS #1: RSA Cryptography Specifications v2.2 — https://www.rfc-editor.org/rfc/rfc8017
- NIST SP 800-56B Rev. 2 — https://csrc.nist.gov/pubs/sp/800/56b/r2/final
- Python cryptography — https://cryptography.io/
- Streamlit — https://docs.streamlit.io/
