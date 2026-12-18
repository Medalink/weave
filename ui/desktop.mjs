export async function desktopUpdate() {
  const { invoke } = window.__TAURI__.core;
  const offer = await invoke("check_update");
  if (!offer) return null;
  const [version, notes] = offer;
  return {
    version,
    notes: notes.split("\n").filter(Boolean),
    apply: () => invoke("install_update", { version }),
  };
}

export async function send(cmd) {
  if (!window.__TAURI__) throw new Error("Open Weave for Windows to connect.");
  return window.__TAURI__.core.invoke("vpn", { cmd });
}

export function setProfileDirty(dirty) {
  return window.__TAURI__.core.invoke("set_profile_dirty", { dirty });
}

export function subscribe(render) {
  return window.__TAURI__.event.listen("vpn:state", event => render(event.payload));
}
