import type { Light } from "../../story/light"
import { across, bridge, panX, send, soundOfSend, spark, timing, type Send } from "../../story/beats"
import { Carried, Frame, Wire } from "../../story/devices"
import { flashes, rolling, shade, span, springAt, springs, wipe, working, type Box } from "../../story/motion"
import { Story, type StoryApi, type StoryScene } from "../../story/Story"

// Pairing (`deadbolt/pair/3`): a new phone shows a five-word code that works once, for five minutes; you type it on
// the desktop (already a member), which finds the phone by the code and dials it. Both run a PAKE on the code and
// prove they got the same key, which spends the code; the phone signs consent to join "personal", and the desktop
// signs Add(phone) and streams the vault over the same connection.

const W = 940, H = 330

const PHONE: Box = [54, 48, 276, 236]
const DESKTOP: Box = [610, 48, 276, 236]

const carryCode = bridge([PHONE[0] + PHONE[2] / 2, PHONE[1]], [DESKTOP[0] + DESKTOP[2] / 2, DESKTOP[1]], 34)
const lane1 = across([DESKTOP[0], 124], [PHONE[0] + PHONE[2], 124], .35)
const lane2 = across([PHONE[0] + PHONE[2], 166], [DESKTOP[0], 166], .35)
const lane3 = across([DESKTOP[0], 208], [PHONE[0] + PHONE[2], 208], .35)

type Shot = Send & { id: string; lane: string; label?: string }

const sCarry: Shot = { id: "carry", lane: "carry", path: carryCode, at: 2.7, flight: .95, label: "typed · violin-garden…", into: { box: DESKTOP } }
const sDial: Shot = { id: "dial", lane: "l1", path: lane1, at: 4.1, flight: .85, label: "dial · pair/3", into: { box: PHONE } }
const sProofA: Shot = { id: "proofA", lane: "l1", path: lane1, at: 5.8, flight: .85, label: "pake · confirm", into: { box: PHONE } }
const sProofB: Shot = { id: "proofB", lane: "l2", path: lane2, at: 5.95, flight: .85, label: "pake · confirm", into: { box: DESKTOP } }
/** Both confirmations hold: the code is spent. */
const PROVEN_AT = 8.5
const sOffer: Shot = { id: "offer", lane: "l1", path: lane1, at: 11.5, flight: .8, label: "offer · personal", into: { box: PHONE } }
const sConsent: Shot = { id: "consent", lane: "l2", path: lane2, at: timing(sOffer).lands + .12, flight: .85, label: "signed consent", into: { box: DESKTOP } }
const ADD_AT = 14.5
const sMem: Shot = { id: "mem", lane: "l1", path: lane1, at: ADD_AT + .25, flight: .85, label: "Add(phone) + mem", tone: "red", into: { box: PHONE, tone: "red" } }
const sEntries: Shot = { id: "entries", lane: "l3", path: lane3, at: ADD_AT + .6, flight: .9, label: "vault entries", into: { box: PHONE } }
const ADMITTED = timing(sEntries).lands

const SHOTS: readonly Shot[] = [sCarry, sDial, sProofA, sProofB, sOffer, sConsent, sMem, sEntries]

const PHONE_IMPULSES = [.15, timing(sDial).lands, PROVEN_AT, sConsent.at, ADMITTED]
const DESKTOP_IMPULSES = [timing(sCarry).lands, sDial.at, PROVEN_AT, ADD_AT]

export const pairScene: StoryScene = {
  label: "A new phone shows a five-word code; you type it on the desktop, which dials the phone, both prove the code once, and the desktop admits the phone.",
  width: W, height: H, duration: 18.2,
  sounds: [
    { at: .15, cue: "write", detail: { pan: panX(PHONE[0] + PHONE[2] / 2, W) } },
    ...soundOfSend(sCarry, W, .8).cues,
    ...soundOfSend(sDial, W, .8).cues,
    ...soundOfSend(sProofA, W, .75).cues,
    { at: PROVEN_AT, cue: "codeMatch", detail: { pan: 0 } },
    ...soundOfSend(sConsent, W, .8).cues,
    { at: ADD_AT, cue: "seal", detail: { pan: panX(DESKTOP[0] + DESKTOP[2] / 2, W) } },
    { at: ADMITTED, cue: "join", detail: { pan: panX(PHONE[0] + PHONE[2] / 2, W) } },
  ],
  flights: [sCarry, sDial, sProofA, sConsent, sMem].map(s => soundOfSend(s, W, .75).flight),
  steps: [
    {
      at: 0,
      focus: { phone: 1, desktop: .5 },
      caption: { text: "the new phone shows a five-word code that works once, for five minutes", anchor: [PHONE[0] + PHONE[2], 100], place: [346, 100], align: "start", delay: 0 },
    },
    {
      at: 2.5,
      focus: { phone: .9, desktop: 1, carry: 1, l1: 1 },
      caption: { text: "you type the code on the desktop, which finds the phone by it and dials", anchor: carryCode.at(.5), place: [470, 54], align: "below", delay: .25 },
    },
    {
      at: 5.6,
      focus: { phone: 1, desktop: 1, l1: 1, l2: 1 },
      caption: { text: "both run a pake on the code and prove they got the same key", anchor: lane2.at(.5), place: [470, 220], align: "below", delay: .25 },
    },
    {
      at: 8.3,
      focus: { phone: 1, desktop: 1 },
      caption: { text: "the proof holds, and the code is spent: a wrong guess would have spent it too", anchor: [DESKTOP[0] + 16, DESKTOP[1] + 194], place: [594, DESKTOP[1] + 194], align: "end", delay: .25 },
    },
    {
      at: 11.3,
      focus: { phone: 1, desktop: 1, l1: 1, l2: 1 },
      caption: { text: "the phone signs its consent to join that vault", anchor: lane2.at(.48), place: [470, 108], align: "above", delay: .3 },
    },
    {
      at: 14.3,
      focus: { phone: 1, desktop: 1, l1: 1, l3: 1 },
      caption: { text: "the desktop signs Add(phone) and streams the vault", anchor: lane3.at(.5), place: [470, 220], align: "below", delay: .25 },
    },
  ],
  draw: (t, light, story) => {
    for (const shot of SHOTS) send(light, shot, t)
    spark(light, [DESKTOP[0] + 24, DESKTOP[1] + 132], t - ADD_AT, "red", .85)
    return <Pair t={t} light={light} story={story} />
  },
}

function CodeWords({ x, y, t, story }: { x: number; y: number; t: number; story: StoryApi }) {
  // Prints left to right on the first step, then dims softly once the proof spends it.
  const print = story.reduced ? 1 : wipe(t, .05, .42)
  const dim = 1 - .78 * springAt(t - PROVEN_AT, springs.calm)
  return <g opacity={dim}>
    <clipPath id="pair-code-wipe">
      <rect x={x} y={y - 12} width={240 * print} height={44} />
    </clipPath>
    <g clipPath="url(#pair-code-wipe)">
      <text x={x} y={y} dominantBaseline="middle" className="story-entry" fill="#e8e4dc">violin-garden-</text>
      <text x={x} y={y + 18} dominantBaseline="middle" className="story-entry" fill="#e8e4dc">tiger-lamp-zoo</text>
    </g>
  </g>
}

function Pair({ t, light, story }: { t: number; light: Light; story: StoryApi }) {
  const phoneHeat = flashes(t, [timing(sDial).lands, timing(sProofA).lands, PROVEN_AT, timing(sOffer).lands, ADMITTED], 1.15)
  const deskHeat = flashes(t, [timing(sCarry).lands, timing(sProofB).lands, PROVEN_AT, timing(sConsent).lands, ADD_AT], 1.15)

  // Same phone card keeps its identity from listening newcomer to admitted member.
  const phoneDetail = rolling(t, [[0, "new · listening"], [timing(sDial).lands, "pairing…"], [ADMITTED, "member · synced"]], 3)

  const provenText = working("proven", t, PROVEN_AT, PROVEN_AT + .38, 7, "")
  // The hints under the verdict print in once it has locked.
  const hinted = span(t, PROVEN_AT + .3, PROVEN_AT + .6)
  const phoneNote = rolling(t, [[0, "once · 5 minutes"], [sConsent.at, "signed consent · personal"], [ADMITTED, "vault history applied"]], 5)
  const deskNote = rolling(t, [[0, "waiting for the code"], [timing(sCarry).lands, "$ deadbolt approve violin-…"], [ADD_AT, "signed Add(phone)"]], 9)

  return <>
    <Wire id="carry" d={carryCode.d} t={t} story={story} dashed />
    <Wire id="l1" d={lane1.d} t={t} story={story} />
    <Wire id="l2" d={lane2.d} t={t} story={story} />
    <Wire id="l3" d={lane3.d} t={t} story={story} />

    <Frame id="phone" box={PHONE} t={t} story={story} light={light} glyph="phone" impulses={PHONE_IMPULSES}
      label="phone" detail={phoneDetail} heat={phoneHeat} dashed={1 - wipe(t, ADMITTED, .4)} headerY={PHONE[1] + 23}>
      <line x1={PHONE[0] + 14} x2={PHONE[0] + PHONE[2] - 14} y1={PHONE[1] + 44} y2={PHONE[1] + 44} stroke="#1f1f1f" />
      <text x={PHONE[0] + 18} y={PHONE[1] + 64} dominantBaseline="middle" className="story-entry" fill="#cfcac1">$ deadbolt join</text>
      <CodeWords x={PHONE[0] + 18} y={PHONE[1] + 92} t={t} story={story} />
      <text x={PHONE[0] + 18} y={PHONE[1] + 136} dominantBaseline="middle" className="story-note" fill="#8d8a84">{phoneNote}</text>
      {provenText && <>
        <text x={PHONE[0] + 18} y={PHONE[1] + 194} dominantBaseline="middle" className="story-code" fill="#e8e4dc">{provenText}</text>
        <text x={PHONE[0] + 18} y={PHONE[1] + 220} dominantBaseline="middle" className="story-note" fill="#7a7a7a" opacity={hinted}>code spent · works once</text>
      </>}
    </Frame>

    <Frame id="desktop" box={DESKTOP} t={t} story={story} light={light} glyph="desktop" impulses={DESKTOP_IMPULSES}
      label="desktop" detail="member" heat={deskHeat} headerY={DESKTOP[1] + 23}>
      <line x1={DESKTOP[0] + 14} x2={DESKTOP[0] + DESKTOP[2] - 14} y1={DESKTOP[1] + 44} y2={DESKTOP[1] + 44} stroke="#1f1f1f" />
      <text x={DESKTOP[0] + 18} y={DESKTOP[1] + 64} dominantBaseline="middle" className="story-entry"
        fill={shade("#cfcac1", ["#ff5242", span(t, ADD_AT, ADD_AT + .15)])}>{deskNote}</text>
      {provenText && <>
        <text x={DESKTOP[0] + 18} y={DESKTOP[1] + 194} dominantBaseline="middle" className="story-code" fill="#e8e4dc">{provenText}</text>
        <text x={DESKTOP[0] + 18} y={DESKTOP[1] + 220} dominantBaseline="middle" className="story-note" fill="#9e9a92" opacity={hinted}>bound to tls + both keys</text>
      </>}
    </Frame>

    {SHOTS.map(shot => <Carried key={shot.id} shot={shot} t={t} label={shot.label} />)}
  </>
}

export function PairStory() {
  return <Story scene={pairScene} />
}
