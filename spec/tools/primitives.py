#!/usr/bin/env python3
"""Makes spec/vectors/primitives.json from the public test vectors.

The file contains test vectors for the algorithms that the libraries use:
ML-KEM-1024, ML-DSA-87, ECDSA P-256 with SHA-256, ECDH P-256, AES-256-GCM
and HKDF-SHA-384. This script selects the vectors and changes their format.
It does not calculate values.

Sources:

- NIST ACVP-Server (FIPS 203 and FIPS 204):
  https://github.com/usnistgov/ACVP-Server, directory gen-val/json-files
- NIST CAVP (ECDSA, ECDH and AES-GCM): https://csrc.nist.gov, Cryptographic
  Algorithm Validation Program
- Project Wycheproof (HKDF-SHA-384, and ML-KEM decapsulation with a seed):
  https://github.com/C2SP/wycheproof, directory testvectors_v1

NIST gives no fixed vectors for HKDF with SHA-384. The NIST vectors for the
ML-KEM decapsulation contain the private key in its long form, and the
libraries accept only the seed. Thus these two groups come from Wycheproof.

Usage:

    python3 spec/tools/primitives.py --download DIRECTORY
    python3 spec/tools/primitives.py DIRECTORY

The first command gets the source files. The second command reads them and
writes spec/vectors/primitives.json.
"""

import base64
import hashlib
import json
import pathlib
import sys
import urllib.request
import zipfile

ACVP = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/{revision}/gen-val/json-files/"
WYCHEPROOF = "https://raw.githubusercontent.com/C2SP/wycheproof/{revision}/testvectors_v1/"
CAVP = "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/"

# The revisions of the two repositories at the time of the selection.
ACVP_REVISION = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
WYCHEPROOF_REVISION = "cb2308fa39a7451e03405ef4796d62dc9924d82d"

SOURCES = {
    "mlkem-keygen.json": ACVP + "ML-KEM-keyGen-FIPS203/internalProjection.json",
    "mlkem-encapdecap.json": ACVP + "ML-KEM-encapDecap-FIPS203/internalProjection.json",
    "mldsa-keygen.json": ACVP + "ML-DSA-keyGen-FIPS204/internalProjection.json",
    "mldsa-sigver.json": ACVP + "ML-DSA-sigVer-FIPS204/internalProjection.json",
    "mlkem-wycheproof.json": WYCHEPROOF + "mlkem_1024_test.json",
    "hkdf-sha384.json": WYCHEPROOF + "hkdf_sha384_test.json",
    "ecdsa.zip": CAVP + "dss/186-4ecdsatestvectors.zip",
    "ecdh.zip": CAVP + "components/ecccdhtestvectors.zip",
    "gcm.zip": CAVP + "mac/gcmtestvectors.zip",
}


def url(name):
    revision = WYCHEPROOF_REVISION if "wycheproof" in SOURCES[name] else ACVP_REVISION
    return SOURCES[name].format(revision=revision)


def download(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name in SOURCES:
        request = urllib.request.Request(url(name), headers={"User-Agent": "curl"})
        with urllib.request.urlopen(request, timeout=120) as response:
            (directory / name).write_bytes(response.read())
        print("got", name)


def b64(hexadecimal):
    return base64.b64encode(bytes.fromhex(hexadecimal)).decode()


def groups(directory, name, **conditions):
    """Returns the tests of the groups of a JSON file that have the properties."""
    document = json.loads((directory / name).read_text())
    for group in document["testGroups"]:
        if all(group.get(key) == value for key, value in conditions.items()):
            yield from group["tests"]


def records(text):
    """Returns the records of a CAVP response file, each with its section.

    A record is a group of `name = value` lines. One `[...]` line or more
    start a section.
    """
    section, header, record = "", False, {}
    for line in text.splitlines() + [""]:
        line = line.strip()
        if line.startswith("#"):
            continue
        if line.startswith("["):
            section = section + line if header else line
            header = True
            continue
        header = False
        if not line:
            if record:
                yield section, record
            record = {}
            continue
        name, _, value = line.partition("=")
        record[name.strip()] = value.strip()


def member(directory, archive, suffix):
    with zipfile.ZipFile(directory / archive) as file:
        names = [name for name in file.namelist() if name.endswith(suffix)]
        if len(names) != 1:
            raise SystemExit(f"{archive}: {suffix}: {names}")
        return file.read(names[0]).decode()


def make(directory):
    out = {"sources": []}
    for name in SOURCES:
        digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
        out["sources"].append({"file": name, "url": url(name), "sha256": digest})

    # FIPS 203, key generation: the seed is d || z.
    out["mlkem1024_keygen"] = [
        {"id": f"ACVP ML-KEM-keyGen tcId {t['tcId']}", "seed": b64(t["d"] + t["z"]), "ek": b64(t["ek"])}
        for t in list(groups(directory, "mlkem-keygen.json", parameterSet="ML-KEM-1024"))[:10]
    ]
    # FIPS 203, encapsulation with the random value m.
    out["mlkem1024_encap"] = [
        {"id": f"ACVP ML-KEM-encapDecap tcId {t['tcId']}", "ek": b64(t["ek"]), "m": b64(t["m"]),
         "c": b64(t["c"]), "k": b64(t["k"])}
        for t in list(groups(directory, "mlkem-encapdecap.json", parameterSet="ML-KEM-1024",
                             function="encapsulation"))[:10]
    ]
    # Decapsulation with a private key from a seed. The list includes
    # ciphertexts that are not correct: the result is then a key from the
    # implicit rejection.
    tests = list(groups(directory, "mlkem-wycheproof.json", parameterSet="ML-KEM-1024"))
    normal = [t for t in tests if not t["flags"]][:6]
    special = [t for t in tests if t["flags"]]
    out["mlkem1024_decap"] = [
        {"id": f"Wycheproof mlkem_1024_test tcId {t['tcId']}", "seed": b64(t["seed"]), "ek": b64(t["ek"]),
         "c": b64(t["c"]), "k": b64(t["K"])}
        for t in normal + special if t["result"] == "valid"
    ]

    # FIPS 204, key generation.
    out["mldsa87_keygen"] = [
        {"id": f"ACVP ML-DSA-keyGen tcId {t['tcId']}", "seed": b64(t["seed"]), "pk": b64(t["pk"])}
        for t in list(groups(directory, "mldsa-keygen.json", parameterSet="ML-DSA-87"))[:5]
    ]
    # FIPS 204, verification: the external interface without a hash before
    # the signature.
    out["mldsa87_verify"] = [
        {"id": f"ACVP ML-DSA-sigVer tcId {t['tcId']}", "pk": b64(t["pk"]), "message": b64(t["message"]),
         "context": b64(t["context"]), "signature": b64(t["signature"]), "valid": t["testPassed"],
         "reason": t["reason"]}
        for t in groups(directory, "mldsa-sigver.json", parameterSet="ML-DSA-87",
                        signatureInterface="external", preHash="pure")
    ]

    # FIPS 186-4, ECDSA verification.
    out["ecdsa_p256_sha256_verify"] = [
        {"id": f"CAVP 186-4 SigVer P-256 SHA-256 case {n}", "public_key": b64("04" + r["Qx"] + r["Qy"]),
         "message": b64(r["Msg"]), "signature": b64(r["R"] + r["S"]), "valid": r["Result"].startswith("P"),
         "reason": r["Result"]}
        for n, (section, r) in enumerate(
            (s, r) for s, r in records(member(directory, "ecdsa.zip", "/SigVer.rsp"))
            if s == "[P-256,SHA-256]")
    ]
    # SP 800-56A, ECC CDH primitive.
    out["ecdh_p256"] = [
        {"id": f"CAVP ECC CDH P-256 COUNT {r['COUNT']}", "public_key": b64("04" + r["QCAVSx"] + r["QCAVSy"]),
         "private_key": b64(r["dIUT"]), "secret": b64(r["ZIUT"])}
        for section, r in records(member(directory, "ecdh.zip", "KAS_ECC_CDH_PrimitiveTest.txt"))
        if section == "[P-256]"
    ]
    # SP 800-38D, AES-256-GCM decryption with a nonce of 96 bits and a tag
    # of 128 bits. Two vectors that pass and one that fails for each size.
    cases, counts = [], {}
    for section, r in records(member(directory, "gcm.zip", "gcmDecrypt256.rsp")):
        if "[IVlen = 96]" not in section or "[Taglen = 128]" not in section or "Key" not in r:
            continue
        valid = "FAIL" not in r
        key = (section, valid)
        counts[key] = counts.get(key, 0) + 1
        if counts[key] > (2 if valid else 1):
            continue
        cases.append({
            "id": f"CAVP gcmDecrypt256 {section.replace('[Keylen = 256]', '').replace('[IVlen = 96]', '')}"
                  f"[Count = {r['Count']}]",
            "key": b64(r["Key"]), "nonce": b64(r["IV"]), "aad": b64(r["AAD"]), "ciphertext": b64(r["CT"]),
            "tag": b64(r["Tag"]), "plaintext": b64(r.get("PT", "")) if valid else None, "valid": valid,
        })
    out["aes256_gcm"] = cases

    # RFC 5869 with SHA-384.
    out["hkdf_sha384"] = [
        {"id": f"Wycheproof hkdf_sha384_test tcId {t['tcId']}", "ikm": b64(t["ikm"]), "salt": b64(t["salt"]),
         "info": b64(t["info"]), "size": t["size"], "okm": b64(t["okm"])}
        for t in groups(directory, "hkdf-sha384.json") if t["result"] == "valid" and t["size"] <= 256
    ]

    path = pathlib.Path(__file__).resolve().parent.parent / "vectors" / "primitives.json"
    path.write_text(json.dumps(out, indent=1) + "\n")
    for name, value in out.items():
        print(f"{name}: {len(value)}")
    print("wrote", path, path.stat().st_size, "bytes")


if __name__ == "__main__":
    arguments = sys.argv[1:]
    if len(arguments) == 2 and arguments[0] == "--download":
        download(pathlib.Path(arguments[1]))
    elif len(arguments) == 1:
        make(pathlib.Path(arguments[0]))
    else:
        raise SystemExit(__doc__)
