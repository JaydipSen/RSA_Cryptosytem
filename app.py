import base64
import hashlib
import math
import streamlit as st
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

st.set_page_config(page_title="RSA Cryptosystem Lab", page_icon="🔐", layout="wide")
st.title("🔐 RSA Cryptosystem — Interactive Demonstration")
st.caption("Key generation • OAEP encryption • PSS signatures • RSA mathematics")

if "private_pem" not in st.session_state:
    st.session_state.private_pem = ""
if "public_pem" not in st.session_state:
    st.session_state.public_pem = ""
if "ciphertext" not in st.session_state:
    st.session_state.ciphertext = ""
if "signature" not in st.session_state:
    st.session_state.signature = ""

def private_key():
    if not st.session_state.private_pem.strip():
        raise ValueError("Generate a key pair first.")
    return serialization.load_pem_private_key(st.session_state.private_pem.encode(), password=None)

def public_key():
    if not st.session_state.public_pem.strip():
        raise ValueError("Generate a key pair first.")
    return serialization.load_pem_public_key(st.session_state.public_pem.encode())

def b64(data):
    return base64.b64encode(data).decode("ascii")

def unb64(value):
    return base64.b64decode(value.encode("ascii"), validate=True)

with st.sidebar:
    st.header("RSA Cryptosystem Lab")
    st.write("An educational demonstration of public-key cryptography.")
    st.warning("Do not use this demo to protect real secrets. Private keys are held in session state and exported without encryption.")
    st.markdown("**Suggested sequence**\n1. Generate keys\n2. Encrypt and decrypt\n3. Sign and verify\n4. Explore RSA mathematics")

t1, t2, t3, t4, t5 = st.tabs(["1 · Key generation", "2 · Encryption / decryption", "3 · Digital signatures", "4 · RSA mathematics", "5 · Security notes"])

with t1:
    st.subheader("Generate an RSA key pair")
    bits = st.selectbox("RSA modulus size", [2048, 3072, 4096], index=0)
    if st.button("Generate new key pair", type="primary"):
        with st.spinner("Generating RSA keys…"):
            key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
            st.session_state.private_pem = key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()).decode()
            st.session_state.public_pem = key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        st.success(f"Generated a {bits}-bit RSA key pair.")
    if st.session_state.public_pem:
        pub = public_key()
        der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        c1, c2 = st.columns(2)
        c1.metric("Modulus size", f"{pub.key_size} bits")
        c2.metric("Public exponent", str(pub.public_numbers().e))
        st.caption("SHA-256 public-key fingerprint")
        st.code(hashlib.sha256(der).hexdigest())
    st.markdown("**Public key — shareable**")
    st.text_area("Public key PEM", key="public_pem", height=160)
    st.download_button("Download public key", st.session_state.public_pem, "rsa_public_key.pem",
                       mime="application/x-pem-file", disabled=not bool(st.session_state.public_pem))
    st.markdown("**Private key — keep secret**")
    st.text_area("Private key PEM", key="private_pem", height=200)
    st.download_button("Download private key", st.session_state.private_pem, "rsa_private_key.pem",
                       mime="application/x-pem-file", disabled=not bool(st.session_state.private_pem))
    st.warning("The private-key export is unencrypted. Store it securely and do not share it.")

with t2:
    st.subheader("RSA-OAEP encryption and decryption")
    st.write("The practical encryption panel uses RSA-OAEP with SHA-256 and MGF1-SHA-256.")
    left, right = st.columns(2)
    with left:
        msg = st.text_area("Plaintext message", "RSA protects a short message using a public key.", height=120)
        if st.button("Encrypt message", type="primary"):
            try:
                ct = public_key().encrypt(msg.encode("utf-8"), padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
                st.session_state.ciphertext = b64(ct)
                st.success("Message encrypted.")
            except Exception as e:
                st.error(f"Encryption failed: {e}")
        st.text_area("Ciphertext (Base64)", key="ciphertext", height=160)
        st.download_button("Download ciphertext", st.session_state.ciphertext,
                           "rsa_ciphertext.txt", disabled=not bool(st.session_state.ciphertext))
    with right:
        ct_in = st.text_area("Base64 ciphertext to decrypt", value=st.session_state.ciphertext, height=120)
        if st.button("Decrypt ciphertext"):
            try:
                raw = private_key().decrypt(unb64(ct_in.strip()), padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
                st.session_state.recovered = raw.decode("utf-8")
                st.success("Decryption succeeded.")
            except Exception:
                st.session_state.recovered = ""
                st.error("Decryption failed. Check the ciphertext and matching private key.")
        st.text_area("Recovered plaintext", value=st.session_state.get("recovered", ""), height=160, disabled=True)
    st.info("RSA-OAEP accepts only short messages. For files or long data, use hybrid encryption with an authenticated symmetric cipher.")

with t3:
    st.subheader("RSA-PSS digital signatures")
    left, right = st.columns(2)
    with left:
        signed_message = st.text_area("Message to sign", "This message is authentic and unchanged.", height=120)
        if st.button("Sign message", type="primary"):
            try:
                sig = private_key().sign(signed_message.encode("utf-8"),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256())
                st.session_state.signature = b64(sig)
                st.success("Signature generated.")
            except Exception as e:
                st.error(f"Signing failed: {e}")
        st.text_area("Signature (Base64)", key="signature", height=160)
        st.download_button("Download signature", st.session_state.signature, "rsa_signature.txt",
                           disabled=not bool(st.session_state.signature))
    with right:
        verify_message = st.text_area("Message to verify", value=st.session_state.get("signed_message", "This message is authentic and unchanged."), height=120)
        sig_in = st.text_area("Base64 signature", value=st.session_state.signature, height=100)
        if st.button("Verify signature"):
            try:
                public_key().verify(unb64(sig_in.strip()), verify_message.encode("utf-8"),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256())
                st.success("VALID — signature matches this message and public key.")
            except Exception:
                st.error("INVALID — verification failed. Check the message, signature, and public key.")
    st.caption("Changing even one character in the signed message should invalidate the signature.")

with t4:
    st.subheader("Small-number RSA mathematics explorer")
    st.warning("This is unpadded textbook RSA with tiny primes. It is for mathematics teaching only, not security.")
    a, b = st.columns(2)
    p = a.number_input("Prime p", min_value=3, max_value=97, value=61, step=1)
    q = b.number_input("Prime q", min_value=3, max_value=97, value=53, step=1)
    def prime(x):
        return x >= 2 and all(x % k for k in range(2, math.isqrt(x)+1))
    if p == q or not prime(int(p)) or not prime(int(q)):
        st.error("Enter two different prime numbers.")
    else:
        n = int(p*q)
        phi = (int(p)-1)*(int(q)-1)
        options = [x for x in range(3, min(phi, 1000)) if math.gcd(x, phi) == 1]
        e = 17 if 17 in options else options[0]
        d = pow(e, -1, phi)
        st.code(f"n = p × q = {n}\nφ(n) = (p − 1)(q − 1) = {phi}\ne = {e}\nd = e⁻¹ mod φ(n) = {d}")
        m = st.number_input("Integer message m (0 ≤ m < n)", min_value=0, max_value=n-1,
                            value=min(65, n-1), step=1)
        c = pow(int(m), e, n)
        recovered = pow(c, d, n)
        x, y, z = st.columns(3)
        x.metric("Ciphertext c", str(c))
        y.metric("Recovered integer", str(recovered))
        z.metric("Round trip", "Success" if recovered == m else "Mismatch")

with t5:
    st.subheader("Security guidance and limitations")
    st.markdown("""
**What this application demonstrates**
- Public-key encryption: encrypt with the recipient's public key; decrypt with the matching private key.
- Digital signatures: sign with the private key; verify with the corresponding public key.
- OAEP and PSS: standardized randomized padding schemes for RSA encryption and signatures.
- RSA mathematics: the relationship between prime factors, modulus, totient, and exponents.

**Important limitations**
- Raw textbook RSA is deterministic and insecure; never use it for real encryption.
- RSA is not a bulk-data cipher. Use hybrid encryption: AES-GCM for data and RSA-OAEP for the AES key.
- Public-key authenticity must be established through certificates, fingerprints, or another trusted channel.
- Protect private keys with encryption, access controls, backups, and rotation policies.
- This app does not implement PKI, certificate validation, HSM integration, persistent key management, or production access controls.
- Streamlit session state is not a secure vault. Do not enter confidential information.
""")
    st.markdown("**References**")
    st.markdown("- RFC 8017 — PKCS #1: RSA Cryptography Specifications: https://www.rfc-editor.org/rfc/rfc8017\n- NIST SP 800-56B Rev. 2: https://csrc.nist.gov/pubs/sp/800/56b/r2/final\n- Python cryptography documentation: https://cryptography.io/\n- Streamlit documentation: https://docs.streamlit.io/")
