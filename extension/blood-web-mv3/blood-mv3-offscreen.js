// blood-mv3-offscreen.js: WebRTC host for blood-web MV3 extensions (offscreen document, reason
// WEB_RTC; service workers and short-lived pages are no place for an RTCPeerConnection). App-agnostic.
// It decides nothing: an extension page connects a port named "bw.rtc" and drives peer connections by id.
//   {op:"open", id, ice:[urls]}  one ordered DataChannel "p2p"; reports {ev:"offer", id, sdp} and {ev:"cand", id, cand}
//   {op:"answer", id, sdp} | {op:"cand", id, cand} | {op:"send", id, b64} | {op:"close", id}
//   events: {ev:"open", id, local, remote, rtt} (selected candidate pair), {ev:"msg", id, b64}, {ev:"close", id}
// Peer connections live as long as their port; the document closes itself when the last port goes.
const ports = new Set();
const b64 = (buf) => { const b = new Uint8Array(buf); let s = ""; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== "bw.rtc" || port.sender?.id !== chrome.runtime.id) return;
  ports.add(port);
  const peers = new Map();
  const post = (m) => { try { port.postMessage(m); } catch {} };

  function drop(id, tell) {
    const p = peers.get(id);
    if (!p) return;
    peers.delete(id);
    const end = Date.now() + 2000;
    const close = () => (p.dc.readyState === "open" && p.dc.bufferedAmount > 0 && Date.now() < end ? setTimeout(close, 20) : p.pc.close());
    close();
    if (tell) post({ ev: "close", id });
  }

  async function opened(id, p) {
    let local = "", remote = "", rtt = 0;
    try {
      const stats = await p.pc.getStats();
      let pair;
      stats.forEach((s) => { if (s.type === "transport" && s.selectedCandidatePairId) pair = stats.get(s.selectedCandidatePairId); });
      if (!pair) stats.forEach((s) => { if (s.type === "candidate-pair" && s.nominated && s.state === "succeeded") pair = s; });
      if (pair) {
        local = stats.get(pair.localCandidateId)?.candidateType ?? "";
        remote = stats.get(pair.remoteCandidateId)?.candidateType ?? "";
        rtt = Math.round((pair.currentRoundTripTime ?? 0) * 1000);
      }
    } catch {}
    post({ ev: "open", id, local, remote, rtt });
  }

  function open(id, ice) {
    const pc = new RTCPeerConnection({ iceServers: (ice || []).map((urls) => ({ urls })) });
    const dc = pc.createDataChannel("p2p", { ordered: true });
    const p = { pc, dc, q: Promise.resolve(), cands: 0 };
    peers.set(id, p);
    dc.binaryType = "arraybuffer";
    dc.onopen = () => opened(id, p);
    dc.onmessage = (e) => post({ ev: "msg", id, b64: b64(e.data instanceof ArrayBuffer ? e.data : new TextEncoder().encode(e.data)) });
    dc.onclose = () => drop(id, true);
    pc.onicecandidate = (e) => {
      if (e.candidate) { p.cands++; post({ ev: "cand", id, cand: e.candidate.candidate }); return; }
      post({ ev: "cand", id, cand: "" });
      if (!p.cands) drop(id, true); // UDP is blocked: nothing to try
    };
    pc.onconnectionstatechange = () => { if (pc.connectionState === "failed") drop(id, true); };
    p.q = p.q.then(() => pc.createOffer()).then((o) => pc.setLocalDescription(o))
      .then(() => post({ ev: "offer", id, sdp: pc.localDescription.sdp }), () => drop(id, true));
  }

  port.onMessage.addListener((m) => {
    const p = peers.get(m?.id);
    if (m?.op === "open" && !p) open(m.id, m.ice);
    else if (m?.op === "close") drop(m.id, false);
    else if (!p) return;
    else if (m.op === "answer") p.q = p.q.then(() => p.pc.setRemoteDescription({ type: "answer", sdp: m.sdp })).catch(() => drop(m.id, true));
    else if (m.op === "cand" && m.cand) p.q = p.q.then(() => p.pc.addIceCandidate({ candidate: m.cand, sdpMid: "0" })).catch(() => {});
    else if (m.op === "send" && p.dc.readyState === "open") p.dc.send(unb64(m.b64));
  });

  port.onDisconnect.addListener(() => {
    for (const id of [...peers.keys()]) drop(id, false);
    ports.delete(port);
    if (!ports.size) setTimeout(() => { if (!ports.size) window.close(); }, 5000);
  });
});
