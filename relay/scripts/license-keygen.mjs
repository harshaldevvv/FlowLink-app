// Makes the license signing key pair (docs/LICENSING.md "Owner setup"). Run once.
import { generateKeyPairSync } from "node:crypto";
import { writeFileSync } from "node:fs";

const file = "license-signing-key.txt";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
// "wx": never overwrite an existing key.
writeFileSync(file, privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"), { flag: "wx", mode: 0o600 });
console.log(`Private key written to ${file}. Put it in the LICENSE_SIGNING_KEY secret, back it up, then delete the file.`);
console.log(`\nFLOWLINK_LICENSE_PUBKEY=${publicKey.export({ format: "jwk" }).n}`);
