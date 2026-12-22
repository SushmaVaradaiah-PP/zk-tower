/*
Alice's side: prove "I am 18+ on <currentDate>" from her credential.

Usage (from circuits/):
    node scripts/generateProof.js <credential.json> <yyyymmdd> <out_dir>

Writes <out_dir>/proof.json and <out_dir>/public.json, then checks the proof with the verification key (what the Bouncer will do in Rust later).
*/
const fs = require("fs");
const path = require("path");
const snarkjs = require("snarkjs");

const WASM = "compiled/age_over_js/age_over.wasm";
const ZKEY = "compiled/age_over_final.zkey";
const VKEY = "compiled/age_over_verification_key.json";

async function main() {
    const [credentialFile, currentDate, outDir] = process.argv.slice(2);
    if (!credentialFile || !currentDate || !outDir) {
        throw new Error("usage: node scripts/generateProof.js <credential.json> <yyyymmdd> <out_dir>");
    }

    if (!/^\d{8}$/.test(currentDate)) throw new Error(`currentDate must be yyyymmdd, got ${currentDate}`);

    // Circuit input = the ID Office credential + today's date
    const credential = JSON.parse(fs.readFileSync(credentialFile, "utf8"));
    const input = { ...credential, currentDate };

    // Witness + proof in one call. Throws if a check fails (e.g. under 18).
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);

    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, "proof.json"), JSON.stringify(proof, null, 2) + "\n");
    fs.writeFileSync(path.join(outDir, "public.json"), JSON.stringify(publicSignals, null, 2) + "\n");
    console.log("public signals [issuerAx, issuerAy, currentDate]:", publicSignals);

    // Bouncer's check: only the verification key, the public signals and the proof.
    const vkey = JSON.parse(fs.readFileSync(VKEY, "utf8"));
    const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
    if (!ok) throw new Error("proof does not verify");
    console.log(`proof OK, written to ${outDir}`);
}

main()
    .then(() => process.exit(0))
    .catch((err) => {
        console.error(err.message);
        process.exit(1);
    });
