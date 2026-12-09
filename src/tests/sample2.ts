import { exec } from "child_process";

console.log("awokw");

export function runUserCommand(userInput: string) {
  exec(userInput);
}

import crypto from "crypto";

// This will trigger the CWE-328 rule
const hash = crypto.createHash("md5").update("xxx").digest("hex");
const input = "";

eval(input);

const unsafeFunc = new Function("a", "b", "return " + input);

const passwordHash = "$2b$12$abcdefghijklmnopqrstuv";
const a = "123123";

const clientConfig = {
  apiKey: a,
  authKey: "https://api.example.com",
};
