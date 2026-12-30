import { isUtf8 } from "node:buffer";
import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync } from "node:fs";

// Default_Ignorable_Code_Point includes variation selectors and Unicode tags.
// Also flag format controls, line/paragraph separators and controls except TAB, LF and CR.
const invisible = /[\p{Default_Ignorable_Code_Point}\p{Cf}\p{Zl}\p{Zp}\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/u;
const files = execFileSync("git", ["ls-files", "-z"], { encoding: "utf8" });

for (const file of files.split("\0")) {
    if (!file || !lstatSync(file).isFile()) continue;
    const bytes = readFileSync(file);
    // Skip binary assets without letting a NUL hide otherwise valid UTF-8.
    if (bytes.includes(0) && !isUtf8(bytes)) continue;

    const lines = bytes.toString("utf8").split("\n");
    for (const [index, line] of lines.entries()) {
        // Report only the first match per line, even for long encoded payloads.
        const match = invisible.exec(line);
        if (!match) continue;
        const code = match[0].codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
        console.error(`Invisible Unicode U+${code} in ${JSON.stringify(file)}:${index + 1}`);
        process.exitCode = 1;
    }
}
