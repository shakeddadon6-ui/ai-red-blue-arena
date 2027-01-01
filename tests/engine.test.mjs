import test from "node:test";
import assert from "node:assert/strict";
import { SCENARIOS, runMatch, sigmaRule, incidentReport, benchmark, coverageMatrix, sigmaPack, stixBundle, runMatchWithDifficulty } from "../src/engine.js";

test("five scenarios, eight rounds each, unique techniques per scenario", () => {
  assert.equal(Object.keys(SCENARIOS).length, 5);
  for (const s of Object.values(SCENARIOS)) {
    assert.equal(s.rounds.length, 8);
    assert.equal(new Set(s.rounds.map((r) => r.technique)).size, 8);
  }
});

test("same seed replays identical match", () => {
  assert.deepEqual(runMatch("ransomware", 42), runMatch("ransomware", 42));
});

test("different seeds can change confidence", () => {
  const a = runMatch("identity", 1).events.map((e) => e.confidence);
  const b = runMatch("identity", 999).events.map((e) => e.confidence);
  assert.notDeepEqual(a, b);
});

test("scores accumulate and winner is consistent", () => {
  const m = runMatch("supplychain", 7);
  assert.equal(m.redScore, m.events.reduce((s, e) => s + e.redPoints, 0));
  assert.equal(m.blueScore, m.events.reduce((s, e) => s + e.bluePoints, 0));
  assert.equal(m.winner, m.blueScore >= m.redScore ? "BLUE" : "RED");
});

test("red adapts stealth after detection", () => {
  const m = runMatch("ransomware", 42);
  const firstDetected = m.events.findIndex((e) => e.detected);
  if (firstDetected >= 0 && firstDetected < 7) {
    assert.ok(m.events[firstDetected + 1].stealth >= SCENARIOS.ransomware.rounds[firstDetected + 1].stealth);
  }
});

test("sigma rule is valid-looking YAML with MITRE reference", () => {
  const round = SCENARIOS.ransomware.rounds[1];
  const y = sigmaRule(round, "Ransomware Precursor");
  assert.match(y, /title: PowerShell Encoded Command/);
  assert.match(y, /attack\.t1059\.001/);
  assert.match(y, /condition: selection/);
});

test("incident report contains timeline and honesty note", () => {
  const r = incidentReport(runMatch("identity", 3));
  assert.match(r, /## Timeline/);
  assert.match(r, /Simulation only/);
});

test("unknown scenario throws", () => {
  assert.throws(() => runMatch("nope"), /unknown scenario/);
});

test("no real-looking secrets or public IPs in scenarios", () => {
  const text = JSON.stringify(SCENARIOS);
  assert.doesNotMatch(text, /password\s*[:=]\s*[^ ]{8,}/i);
  assert.doesNotMatch(text, /\b(?!192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/);
});

test("benchmark over 500 seeds is measured and bounded", () => {
  for (const id of Object.keys(SCENARIOS)) { const b = benchmark(id, 500);
    assert.equal(b.seeds, 500); assert.ok(b.blueWinRate >= 0 && b.blueWinRate <= 100);
    assert.ok(b.avgDetection > 50); }
});
test("coverage matrix spans tactics and 40 techniques", () => {
  const c = coverageMatrix(); assert.ok(Object.keys(c).length >= 12);
  assert.equal(Object.values(c).flat().length, 40);
});
test("sigma pack contains 8 rules and stix bundle is valid shape", () => {
  assert.equal(sigmaPack("identity").split("\n---\n").length, 8);
  const b = stixBundle(runMatch("ransomware", 42));
  assert.equal(b.type, "bundle"); assert.equal(b.objects.length, 16);
  assert.ok(b.objects.every(o => o.spec_version === "2.1"));
});
test("hard difficulty lowers detection vs easy", () => {
  const hard = runMatchWithDifficulty("supplychain", 42, "hard");
  const easy = runMatchWithDifficulty("supplychain", 42, "easy");
  assert.ok(hard.detectionRate <= easy.detectionRate);
});
import { analystChoices, scoreAnalystDecision, coachDebrief, whatIfContainedAt, navigatorLayer } from "../src/engine.js";
test("human analyst mode: choices include correct containment, scored vs AI", () => {
  const m = runMatch("ransomware", 42);
  for (const e of m.events) {
    const ch = analystChoices(e);
    assert.equal(ch.length, 3);
    assert.ok(ch.some(c => c.id === "contain" && c.quality === 100));
    assert.equal(scoreAnalystDecision(e, "contain").grade, "EXCELLENT");
    assert.ok(ch.filter(c=>c.id!=="contain").every(c=>c.quality<100));
  }
});
test("coach debrief grades analyst and gives purple lesson", () => {
  const m = runMatch("identity", 7);
  const perfect = coachDebrief(m, m.events.map(e=>({round:e.round, choiceId:"contain"})));
  assert.equal(perfect.analystScore, 100);
  assert.match(perfect.purpleLesson, /Purple Team/);
});
test("what-if early containment saves risk", () => {
  const m = runMatch("supplychain", 42);
  const w = whatIfContainedAt(m, 2);
  assert.ok(w.projectedFinalRisk <= w.actualFinalRisk);
  assert.equal(w.containAtRound, 2);
});
test("navigator layer is ATT&CK Navigator shaped", () => {
  const layer = navigatorLayer(runMatch("ransomware", 42));
  assert.equal(layer.domain, "enterprise-attack");
  assert.equal(layer.techniques.length, 8);
  assert.ok(layer.techniques.every(t => t.techniqueID.startsWith("T")));
});

import { lessonFor, quizFor, gradeQuiz, analystRank, leaderboardEntry, sortLeaderboard, dailyChallenge, recruiterReport, parseWazuhAlerts, wazuhRuleXml, twoPlayerRound, validateCommunityScenario, tier2Investigation, scoreTier2, runCampaign, tuningLab, shareCode, parseShareCode, UPGRADES } from "../src/engine.js";
test("academy lesson and quiz teach the technique", () => {
  const e = runMatch("phishing", 42).events[1];
  assert.ok(lessonFor(e).why.length > 20);
  const q = quizFor(e); assert.equal(q.options.length, 3);
  assert.equal(gradeQuiz(e, "a").correct, true);
  assert.equal(gradeQuiz(e, "b").correct, false);
});
test("rank, leaderboard, daily challenge, recruiter report", () => {
  assert.equal(analystRank(100, 8).level, "Purple Team Lead");
  const m = runMatch("agenthijack", 42);
  const entry = leaderboardEntry("Shaked", m, m.events.map(e=>({round:e.round,choiceId:"contain"})));
  assert.equal(entry.analystScore, 100);
  assert.equal(sortLeaderboard([entry])[0].name, "Shaked");
  assert.deepEqual(dailyChallenge("2026-12-20"), dailyChallenge("2026-12-20"));
  assert.match(recruiterReport(m, []), /Recruiter Report/);
});
test("wazuh bridge parses alerts and exports rule xml", () => {
  const rows = parseWazuhAlerts('{"rule":{"id":"5763","level":10,"description":"sshd brute force","mitre":{"id":["T1110"]}},"agent":{"name":"manager"}}');
  assert.equal(rows.length, 1); assert.equal(rows[0].verdict, "CONTAINED");
  assert.match(wazuhRuleXml(runMatch("ransomware",42).events[0]), /<rule id="100201"/);
});
test("two-player, community validation, tier2, campaign, tuning, share", () => {
  const m = runMatch("phishing", 42);
  const r = twoPlayerRound(m.events[0], "loud", "contain");
  assert.ok(r.redPoints >= 0 && r.bluePoints > 0);
  assert.equal(validateCommunityScenario(SCENARIOS.phishing).ok, true);
  assert.equal(validateCommunityScenario({id:"x"}).ok, false);
  const inv = tier2Investigation(m); assert.equal(inv.questions.length, 4);
  assert.ok(scoreTier2(m, [0,0,0,0]).score >= 0);
  const c = runCampaign(42, ["edr","mfa"], 100);
  assert.equal(c.legs.length, 5); assert.ok(c.spent <= 100);
  assert.throws(() => runCampaign(42, UPGRADES.map(u=>u.id), 50), /over budget/);
  const low = tuningLab("ransomware", 25, 100), high = tuningLab("ransomware", 75, 100);
  assert.ok(low.recall >= high.recall); assert.ok(low.falsePositiveRate >= high.falsePositiveRate);
  const code = shareCode(m, [{round:1,choiceId:"contain"}]);
  assert.deepEqual(parseShareCode(code).decisions, [{round:1,choiceId:"contain"}]);
});

test("repeated runs vary visibly across seeds (regression: fixed seed 42)", () => {
  const prints = new Set();
  for (let seed = 1; seed <= 50; seed++) {
    const m = runMatch("ransomware", seed);
    prints.add(JSON.stringify(m.events.map(e => [e.variant, e.telemetry, e.confidence, e.verdict])));
  }
  assert.ok(prints.size >= 45, `expected >=45 distinct matches, got ${prints.size}`);
});
test("every event carries a seeded variant and observable telemetry", () => {
  for (let seed = 1; seed <= 20; seed++) for (const e of runMatch("identity", seed).events) {
    assert.ok(e.variantLabel); assert.match(e.telemetry, /host=WS-/); assert.match(e.telemetry, /192\.0\.2\./);
  }
});

import { readFileSync } from "node:fs";
test("mobile QA regressions: no spoiler, full reset, hero cap, empty name", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.ok(html.includes("Not revealed yet"), "timeline masked before Run");
  assert.ok(!html.includes('value="Shaked"'), "name not prefilled");
  assert.ok(html.includes("max-height:96px"), "hero capped on mobile");
  assert.ok(html.includes('$("redNote").textContent="Adaptive adversary"'), "winner note reset");
  assert.ok(html.includes('$("telemetry").textContent="Awaiting first event'), "telemetry reset");
  assert.ok(html.includes('$("choices").innerHTML=""'), "choices reset");
});

test("tier-2 spoiler regression: locked until final round, reset on rebuild", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  // Initial markup: no questions rendered, box hidden, score disabled, lock note shown
  assert.match(html, /id="tier2Locked"/);
  assert.match(html, /id="tier2" hidden/);
  assert.match(html, /id="scoreTier2" disabled/);
  assert.ok(html.includes("#tier2[hidden]{display:none}"), "hidden wins over inline grid");
  // build() (load / new random / scenario / seed / difficulty) resets, never renders
  const build = html.slice(html.indexOf("function build()"), html.indexOf("function render("));
  assert.ok(build.includes("resetTier2();"), "build resets tier-2");
  assert.ok(!build.includes("renderTier2"), "build must not render tier-2 findings");
  assert.ok(!html.includes("__renderTier2"), "no window render hack left");
  // renderTier2 is called exactly once outside its definition: at the final round in show()
  const calls = [...html.matchAll(/(?<!function )(?<!reset)renderTier2\(\)/g)];
  assert.equal(calls.length, 1, `expected 1 renderTier2 call site, got ${calls.length}`);
  const show = html.slice(html.indexOf("function show(i)"), html.indexOf("function stop()"));
  assert.ok(show.indexOf("renderTier2();") > show.indexOf("i === match.events.length - 1"),
    "tier-2 unlocks only on the last round");
  // reset clears answers and re-locks scoring; scoring is guarded while locked
  const reset = html.slice(html.indexOf("function resetTier2()"), html.indexOf("function renderTier2()"));
  assert.ok(reset.includes('box.innerHTML=""') && reset.includes("box.hidden=true"));
  assert.ok(reset.includes('$("scoreTier2").disabled=true'));
  assert.ok(html.includes("if(idx<match.events.length-1)"), "score guarded before finish");
});
test("mobile hero regression: compact header so the game is above the fold", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  const media = html.slice(html.indexOf("@media(max-width:860px)"));
  assert.ok(media.includes("header{padding:12px 14px 0}"), "compact header padding");
  assert.ok(media.includes("width:min(340px,78vw)"), "hero banner shrunk");
  assert.ok(media.includes("max-height:96px"), "hero height capped well under a screen");
  assert.ok(media.includes("-webkit-line-clamp:3"), "intro text clamped to 3 lines");
  assert.ok(media.includes("font-size:clamp(24px,7vw,34px)"), "smaller mobile title");
});

import { escapeHtml } from "../src/engine.js";

test("community export/import round trip preserves all built-in scenarios", () => {
  for (const scenario of Object.values(SCENARIOS)) {
    const copy = JSON.parse(JSON.stringify(scenario));
    const result = validateCommunityScenario(copy);
    assert.equal(result.ok, true, `${scenario.id}: ${result.errors.join("; ")}`);
  }
});

test("community scenario validation rejects non-string fields and malformed rounds", () => {
  const copy = () => JSON.parse(JSON.stringify(SCENARIOS.phishing));
  for (const value of [[], {}, 1, true, null]) {
    const scenario = copy(); scenario.rounds[0].containment = value;
    assert.equal(validateCommunityScenario(scenario).ok, false);
  }
  const nullRound = copy(); nullRound.rounds[0] = null;
  assert.equal(validateCommunityScenario(nullRound).ok, false);
  const coerced = copy(); coerced.rounds[0].impact = "25";
  assert.equal(validateCommunityScenario(coerced).ok, false);
});

test("plain punctuation round-trips and HTML text/attribute encoding is independent of validator", () => {
  const scenario = JSON.parse(JSON.stringify(SCENARIOS.phishing));
  const plain = 'A -> B & "C" <label>';
  scenario.rounds[0].containment = plain;
  assert.equal(validateCommunityScenario(scenario).ok, true);
  assert.equal(escapeHtml(plain), 'A -&gt; B &amp; &quot;C&quot; &lt;label&gt;');
  assert.equal(escapeHtml(["<label>"]), "&lt;label&gt;");
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.ok(html.includes("escapeHtml as esc"));
  for (const expected of ["esc(c.id)", "esc(c.label)", "esc(ev.name)", "esc(ev.tactic)", "esc(q.question)", "esc(o)"]) {
    assert.ok(html.split("\n").some(line => line.includes("innerHTML") && line.includes(expected)), expected);
  }
});

test("Wazuh skips broken records and keeps subsequent alerts renderable", () => {
  const alerts = [
    null, [], {}, {rule: []}, {rule: {level: [10]}}, {rule: {level: 17}},
    {rule: {level: "10", mitre: {id: "T1110"}}},
    {rule: {level: 7, mitre: {id: ["T1059.001", null, {toString: 1}, "invalid"]}}},
    {rule: {level: 2, description: {toString: 1}, id: [], mitre: {id: 123}},
      agent: {name: {toString: 1}}}
  ];
  const rows = parseWazuhAlerts(alerts.map(a => JSON.stringify(a)).join("\n"));
  assert.deepEqual(rows.map(r => r.verdict), ["CONTAINED", "DETECTED", "MISSED"]);
  assert.deepEqual(rows.map(r => r.mitre.join(",")), ["T1110", "T1059.001", ""]);
  assert.equal(rows[2].ruleId, null);
  assert.equal(rows[2].description, "Wazuh alert");
  assert.equal(rows[2].agent, "manager");
});

test("replay rejects inherited names, invalid seeds and impossible decisions", () => {
  const encode = raw => Buffer.from(raw).toString("base64url");
  for (const raw of ["constructor|42|", "__proto__|42|", "missing|42|", "phishing|1e999|",
    "phishing||", "phishing|0|", "phishing|1000000|", "phishing|42|9:contain",
    "phishing|42|1:contain,1:contain", "phishing|42|1:unknown", "phishing|42||extra"]) {
    assert.throws(() => parseShareCode(encode(raw)), Error, raw);
  }
  for (const seed of [1, 999999]) {
    const match = runMatch("phishing", seed);
    const decisions = match.events.map(e => ({round: e.round, choiceId: analystChoices(e)[0].id}));
    assert.deepEqual(parseShareCode(shareCode(match, decisions)), {scenario:"phishing", seed, decisions});
  }
});
