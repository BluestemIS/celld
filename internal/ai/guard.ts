// Written by rhizod for each AI session. It asks "rhizod guard" before each tool call and blocks when it gets no clear answer.
import { spawnSync } from "node:child_process";

const command = __COMMAND__;

export default function (pi: any) {
  pi.on("tool_call", async (event: any) => {
    const input = JSON.stringify({ tool_name: event.toolName ?? "", tool_input: event.input ?? {}, cwd: process.cwd() });
    const res = spawnSync(command[0], command.slice(1), { input, encoding: "utf-8", timeout: 10000 });
    try {
      const answer = JSON.parse(res.stdout);
      if (!res.error && res.status === 0 && answer.decision === "allow") return undefined;
      return { block: true, reason: answer.reason || "rhizod guard: no reason given" };
    } catch {
      return { block: true, reason: `rhizod guard: failed (status=${res.status}, ${res.error?.message ?? "no answer"})` };
    }
  });
}
