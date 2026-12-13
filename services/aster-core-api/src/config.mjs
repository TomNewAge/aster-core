export function parsePort(value = "3000") {
  if (typeof value !== "string" || !/^\d+$/.test(value)) {
    throw new Error("PORT must contain only decimal digits.");
  }

  const port = Number(value);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error("PORT must be a valid TCP port.");
  }

  return port;
}
