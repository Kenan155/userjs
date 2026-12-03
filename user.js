function whoami(r) {
  const auth = r.headersIn.Authorization || "";
  const match = auth.match(/^Bearer\s+(.+)$/i);

  r.headersOut["Content-Type"] = "application/json; charset=utf-8";
  r.headersOut["Cache-Control"] = "no-store";

  if (!match) {
    r.return(401, JSON.stringify({ error: "No bearer token" }));
    return;
  }

  try {
    const parts = match[1].split(".");
    if (parts.length !== 3) {
      throw new Error("Invalid JWT");
    }

    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString());

    const userInfo = {
      id: claims.sub || "",
      name: claims.name || claims.preferred_username || "",
      email: claims.email || "",
      roles: claims.roles || [],
      expirationDate: (claims.exp || 0) * 1000,
    };

    r.return(200, JSON.stringify(userInfo));
  } catch (e) {
    r.return(400, JSON.stringify({ error: "Invalid JWT: " + e.message }));
  }
}

export default { whoami };
