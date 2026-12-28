import { runConformance } from "./conformance.js";

const args = process.argv.slice(2);
const target = args.find((arg) => !arg.startsWith("--"));
if (!target || args.includes("--help") || args.includes("-h")) {
  process.stderr.write("Usage: npm run conformance -- <participant-origin> [--allow-loopback-http]\n");
  process.exit(target ? 0 : 2);
}

try {
  const report = await runConformance(target, {
    allowLoopbackHttp: args.includes("--allow-loopback-http"),
  });
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  if (report.summary.failed > 0) process.exitCode = 1;
} catch (error) {
  process.stderr.write((error instanceof Error ? error.message : "Conformance run failed") + "\n");
  process.exitCode = 2;
}
