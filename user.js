function b64urlDecode(data) {
  return Buffer.from(data, "base64url").toString("utf-8");
}

function jwtClaims(token) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid JWT");
  }
  return JSON.parse(b64urlDecode(parts[1]));
}

function sendJson(r, code, data) {
  r.headersOut["Content-Type"] = "application/json; charset=utf-8";
  r.return(code, JSON.stringify(data, null, 2));
}

function health(r) {
  r.headersOut["Content-Type"] = "text/plain; charset=utf-8";
  r.return(200, "OK");
}

function whoami(r) {
  const auth = r.headersIn.Authorization || "";
  if (!auth.toLowerCase().startsWith("bearer ")) {
    sendJson(r, 401, { error: "No bearer token" });
    return;
  }

  const token = auth.split(/\s+/, 2)[1].trim();
  try {
    sendJson(r, 200, jwtClaims(token));
  } catch (e) {
    sendJson(r, 400, { error: "Invalid JWT: " + e.message });
  }
}

export default { whoami, health };
