// Test-only adapter: call the production extension's actual registered
// /vpn-start handler on session_start, since --print has no interactive UI.
// This file is never part of the production extension or its installation.
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import vpnForOmp from "../index";
import alternate from "./alternate";

export default function syntheticStart(pi: ExtensionAPI) {
  let start: Parameters<ExtensionAPI["registerCommand"]>[1]["handler"] | undefined;
  const facade = new Proxy(pi, {
    get(target, key) {
      if (key === "registerCommand") {
        return (name: string, command: Parameters<ExtensionAPI["registerCommand"]>[1]) => {
          target.registerCommand(name, command);
          if (name === "vpn-start") start = command.handler;
        };
      }
      const value = Reflect.get(target, key, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  vpnForOmp(facade);
  alternate(pi);
  pi.on("session_start", async (_event, ctx) => {
    if (!start) throw new Error("managed test command not registered");
    await start("", ctx);
  });
}
