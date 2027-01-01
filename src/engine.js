// Deterministic Red vs Blue simulation engine.
// No real attacks, no network calls, no credentials. All indicators use
// documentation ranges (RFC 5737) and reserved domains (RFC 2606).

export const SCENARIOS = {
  ransomware: {
    id: "ransomware",
    name: "Ransomware Precursor",
    tagline: "Phishing to domain-wide encryption attempt",
    asset: "Finance workstation WS-FIN-07",
    rounds: [
      { tactic: "Initial Access", technique: "T1566.001", name: "Spearphishing Attachment", red: "Delivers a macro-enabled invoice lure to a finance user.", telemetry: "Outlook attachment hash seen on 1 host; child process WINWORD -> powershell", node: "endpoint", stealth: 42, impact: 30, sigma: { logsource: "process_creation", selection: { ParentImage: "*\\WINWORD.EXE", Image: "*\\powershell.exe" } }, blue: "Detonates the attachment, extracts the macro chain and isolates the host process tree.", containment: "Kill process tree + quarantine attachment" },
      { tactic: "Execution", technique: "T1059.001", name: "PowerShell Encoded Command", red: "Runs an encoded command that downloads a second stage.", telemetry: "Sysmon 1: powershell -EncodedCommand, parent WINWORD, marker SOC-LAB", node: "endpoint", stealth: 35, impact: 45, sigma: { logsource: "process_creation", selection: { Image: "*\\powershell.exe", CommandLine: "*-EncodedCommand*" } }, blue: "Decodes the payload, finds the staging URL and blocks the domain at the proxy.", containment: "Block domain + revoke session tokens" },
      { tactic: "Persistence", technique: "T1547.001", name: "Registry Run Key", red: "Plants a Run key so the implant survives reboot.", telemetry: "Sysmon 13: HKCU Run key set to %APPDATA%\\update.exe, unsigned binary", node: "endpoint", stealth: 55, impact: 40, sigma: { logsource: "registry_set", selection: { TargetObject: "*\\CurrentVersion\\Run\\*", Details: "*AppData*" } }, blue: "Correlates unsigned binary + Run key + recent macro execution into one incident.", containment: "Remove Run key + quarantine binary" },
      { tactic: "Credential Access", technique: "T1003.001", name: "LSASS Memory Access", red: "Attempts to dump credentials from LSASS memory.", telemetry: "Sysmon 10: unknown process opened lsass.exe with GrantedAccess 0x1010", node: "identity", stealth: 28, impact: 85, sigma: { logsource: "process_access", selection: { TargetImage: "*\\lsass.exe", GrantedAccess: "0x1010" } }, blue: "High-confidence credential theft. Forces password reset for exposed accounts.", containment: "Reset exposed passwords + enable Credential Guard" },
      { tactic: "Lateral Movement", technique: "T1021.002", name: "SMB Admin Shares", red: "Uses stolen credentials to reach file servers over SMB.", telemetry: "4624 type 3 logons to 6 servers in 90 seconds from one workstation", node: "server", stealth: 38, impact: 80, sigma: { logsource: "security", selection: { EventID: 4624, LogonType: 3 } }, blue: "Graph analysis shows impossible fan-out; segments the workstation VLAN.", containment: "Segment VLAN + disable compromised account" },
      { tactic: "Defense Evasion", technique: "T1497", name: "Virtualization / Sandbox Evasion", red: "Checks for sandbox artifacts before deploying the encryptor.", telemetry: "WMI queries for VM model + sleep timer + mouse movement check", node: "endpoint", stealth: 62, impact: 35, sigma: { logsource: "process_creation", selection: { CommandLine: "*Win32_ComputerSystem*" } }, blue: "Recognizes evasion checks as a pre-encryption signal and raises severity.", containment: "Snapshot host + hunt same hash fleet-wide" },
      { tactic: "Impact", technique: "T1486", name: "Data Encrypted for Impact", red: "Starts mass file encryption on shared drives.", telemetry: "4,200 file renames/minute, entropy spike, ransom note dropped", node: "data", stealth: 8, impact: 100, sigma: { logsource: "file_event", selection: { TargetFilename: "*.locked" } }, blue: "Entropy + rename velocity triggers automatic share freeze before completion.", containment: "Freeze shares + restore from immutable backup" },
      { tactic: "Exfiltration", technique: "T1567.002", name: "Exfiltration to Cloud Storage", red: "Tries to upload stolen finance data to cloud storage.", telemetry: "1.8 GB egress to rare storage domain, user normally uploads <50 MB/day", node: "cloud", stealth: 30, impact: 90, sigma: { logsource: "proxy", selection: { "c-uri": "*storage.example.invalid*" } }, blue: "Egress anomaly + DLP fingerprint match stops the upload mid-transfer.", containment: "Block egress + open privacy review" },
    ],
  },
  identity: {
    id: "identity",
    name: "Cloud Identity Takeover",
    tagline: "Password spray to mailbox rule persistence",
    asset: "Entra ID tenant, executive mailbox",
    rounds: [
      { tactic: "Credential Access", technique: "T1110.003", name: "Password Spraying", red: "Sprays one common password across 400 accounts.", telemetry: "Entra sign-ins: 400 failures, 1 success, same ASN, rotating user agents", node: "identity", stealth: 48, impact: 55, sigma: { logsource: "azure_signin", selection: { ResultType: 50126 } }, blue: "Detects spray pattern across accounts, not per-account lockout noise.", containment: "Block ASN + force MFA re-registration" },
      { tactic: "Initial Access", technique: "T1078.004", name: "Valid Cloud Account", red: "Signs in as a finance manager from an unusual country.", telemetry: "Impossible travel: Tel Aviv -> Frankfurt in 22 minutes", node: "identity", stealth: 33, impact: 70, sigma: { logsource: "azure_signin", selection: { RiskEventType: "unlikelyTravel" } }, blue: "Risk-based Conditional Access steps up authentication and alerts SOC.", containment: "Revoke refresh tokens + require compliant device" },
      { tactic: "Persistence", technique: "T1098.002", name: "Mailbox Forwarding Rule", red: "Creates a hidden rule forwarding invoices to an external address.", telemetry: "New-InboxRule: forward to external domain, mark as read, delete original", node: "cloud", stealth: 66, impact: 65, sigma: { logsource: "exchange_audit", selection: { Operation: "New-InboxRule" } }, blue: "Flags external forwarding + delete-after-read as BEC persistence.", containment: "Delete rule + audit 30 days of mail flow" },
      { tactic: "Discovery", technique: "T1087.004", name: "Cloud Account Discovery", red: "Enumerates users, groups and privileged roles via Graph API.", telemetry: "Graph calls: 900 directory reads in 5 minutes from one token", node: "cloud", stealth: 52, impact: 45, sigma: { logsource: "azure_audit", selection: { OperationName: "List users" } }, blue: "Throttles the token and correlates enumeration with the risky sign-in.", containment: "Revoke token + review role assignments" },
      { tactic: "Privilege Escalation", technique: "T1078.003", name: "Local / Admin Account Abuse", red: "Adds itself to a helpdesk admin group.", telemetry: "Add member to role-assignable group outside change window", node: "identity", stealth: 40, impact: 88, sigma: { logsource: "azure_audit", selection: { OperationName: "Add member to group" } }, blue: "PIM alert fires; membership change has no approved ticket.", containment: "Remove membership + require PIM approval" },
      { tactic: "Collection", technique: "T1114.002", name: "Remote Email Collection", red: "Bulk-downloads mailbox folders over IMAP.", telemetry: "IMAP sync of 12 GB from a new client fingerprint", node: "data", stealth: 36, impact: 82, sigma: { logsource: "exchange_audit", selection: { Operation: "MailItemsAccessed" } }, blue: "Volume + new client + risky session = confirmed collection.", containment: "Disable legacy auth + isolate mailbox" },
      { tactic: "Defense Evasion", technique: "T1562.008", name: "Disable Cloud Logs", red: "Tries to shorten audit log retention.", telemetry: "Set-AdminAuditLogConfig attempt by non-admin session", node: "cloud", stealth: 25, impact: 60, sigma: { logsource: "exchange_audit", selection: { Operation: "Set-AdminAuditLogConfig" } }, blue: "Tamper attempt itself becomes the highest-severity alert.", containment: "Lock audit config + preserve evidence" },
      { tactic: "Impact", technique: "T1657", name: "Financial Theft", red: "Sends a fraudulent payment instruction from the real mailbox.", telemetry: "Outbound mail with new IBAN, reply-to mismatch, urgent language", node: "data", stealth: 44, impact: 95, sigma: { logsource: "mail_gateway", selection: { Subject: "*urgent payment*" } }, blue: "Payment-fraud model holds the message and calls the approver out of band.", containment: "Hold payment + notify finance by phone" },
    ],
  },
  supplychain: {
    id: "supplychain",
    name: "Supply-Chain & DNS C2",
    tagline: "Compromised update to covert DNS channel",
    asset: "Build server + 120 endpoints",
    rounds: [
      { tactic: "Initial Access", technique: "T1195.002", name: "Compromised Software Supply Chain", red: "Ships a trojanized update through a trusted vendor channel.", telemetry: "Signed update, new signer certificate, install spike at 03:00", node: "server", stealth: 72, impact: 75, sigma: { logsource: "process_creation", selection: { Image: "*\\vendor-update.exe" } }, blue: "Signer change + off-hours rollout triggers staged-deployment hold.", containment: "Halt rollout + pin previous version" },
      { tactic: "Execution", technique: "T1204.002", name: "Malicious File Execution", red: "Update spawns a hidden helper process on endpoints.", telemetry: "vendor-update.exe -> rundll32 with unsigned DLL in Temp", node: "endpoint", stealth: 50, impact: 55, sigma: { logsource: "process_creation", selection: { ParentImage: "*\\vendor-update.exe", Image: "*\\rundll32.exe" } }, blue: "Parent-child anomaly across 120 hosts confirms supply-chain scope.", containment: "Quarantine DLL fleet-wide" },
      { tactic: "Command and Control", technique: "T1071.004", name: "DNS C2", red: "Beacons through DNS TXT queries encoding host data.", telemetry: "TXT queries, 180-char subdomains, fixed 60s interval, rare domain", node: "cloud", stealth: 58, impact: 68, sigma: { logsource: "dns", selection: { QueryType: "TXT" } }, blue: "Entropy + length + periodicity scoring identifies the covert channel.", containment: "Sinkhole domain + block TXT egress" },
      { tactic: "Discovery", technique: "T1018", name: "Remote System Discovery", red: "Scans the internal network for build servers.", telemetry: "SYN scan of 254 hosts, ports 445/3389/5985, from one endpoint", node: "server", stealth: 30, impact: 50, sigma: { logsource: "network", selection: { DestinationPort: 445 } }, blue: "Scan fan-out from a workstation is never benign; host isolated.", containment: "Isolate host + review scan targets" },
      { tactic: "Credential Access", technique: "T1552.001", name: "Credentials in Files", red: "Harvests CI tokens from build configuration files.", telemetry: "Reads of .env and CI config by the helper process", node: "server", stealth: 46, impact: 86, sigma: { logsource: "file_access", selection: { TargetFilename: "*.env" } }, blue: "Token-file access by non-build process triggers secret rotation.", containment: "Rotate CI tokens + purge caches" },
      { tactic: "Persistence", technique: "T1053.005", name: "Scheduled Task", red: "Creates a scheduled task masquerading as vendor maintenance.", telemetry: "schtasks /create, SYSTEM, binary in ProgramData, no vendor signature", node: "endpoint", stealth: 57, impact: 58, sigma: { logsource: "process_creation", selection: { Image: "*\\schtasks.exe", CommandLine: "*/create*" } }, blue: "Task name mimics vendor but path and signer do not match.", containment: "Delete task + hunt identical tasks" },
      { tactic: "Exfiltration", technique: "T1048.003", name: "Exfiltration Over DNS", red: "Exfiltrates source code chunks inside DNS queries.", telemetry: "4,000 TXT queries/hour, base32 payloads, one destination domain", node: "data", stealth: 41, impact: 92, sigma: { logsource: "dns", selection: { QueryType: "TXT", QueryName: "*.example.invalid" } }, blue: "Decodes sample payloads, proves source-code theft, preserves evidence.", containment: "Sinkhole + legal notification path" },
      { tactic: "Impact", technique: "T1495", name: "Firmware / Build Corruption", red: "Attempts to poison the next release build.", telemetry: "Build script hash changed outside version control", node: "server", stealth: 39, impact: 97, sigma: { logsource: "file_event", selection: { TargetFilename: "*build.ps1" } }, blue: "Reproducible-build check fails; release is blocked automatically.", containment: "Block release + rebuild from clean source" },
    ],
  },
};

export function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function sigmaRule(round, scenarioName) {
  const sel = Object.entries(round.sigma.selection)
    .map(([k, v]) => `        ${k}${typeof v === "string" && v.includes("*") ? "|contains" : ""}: ${JSON.stringify(String(v).replaceAll("*", ""))}`)
    .join("\n");
  return [
    `title: ${round.name} (${round.technique})`,
    `id: arena-${round.technique.toLowerCase().replace(".", "-")}`,
    `status: experimental`,
    `description: Generated by AI Red vs Blue Arena during ${scenarioName}. Tune before production use.`,
    `references:`,
    `    - https://attack.mitre.org/techniques/${round.technique.replace(".", "/")}/`,
    `logsource:`,
    `    category: ${round.sigma.logsource}`,
    `    product: windows`,
    `detection:`,
    `    selection:`,
    sel,
    `    condition: selection`,
    `falsepositives:`,
    `    - Legitimate administration matching the same pattern; baseline before alerting.`,
    `level: ${round.impact >= 85 ? "critical" : round.impact >= 65 ? "high" : "medium"}`,
    `tags:`,
    `    - attack.${round.tactic.toLowerCase().replaceAll(" ", "_")}`,
    `    - attack.${round.technique.toLowerCase()}`,
  ].join("\n");
}

// One full match. Red adapts: after a strong blue detection it raises
// stealth; after a miss it pushes impact. Blue confidence blends telemetry
// quality (inverse stealth), impact and a seeded jitter, so the same seed
// always replays the same match.
export function randomSeed() {
  const c = globalThis.crypto;
  if (c?.getRandomValues) { const a = new Uint32Array(1); c.getRandomValues(a); return (a[0] % 999999) + 1; }
  return Math.floor(Math.random() * 999999) + 1;
}
const VARIANTS = [
  { id: "quiet", label: "Quiet variant", red: "This time Red throttles activity to blend into normal traffic.", stealth: 8, impact: -4 },
  { id: "burst", label: "Burst variant", red: "This time Red moves in a short burst before defenders can correlate it.", stealth: -7, impact: 6 },
  { id: "lotl", label: "Living-off-the-land variant", red: "This time Red abuses trusted built-in tools and legitimate accounts.", stealth: 5, impact: 2 },
  { id: "decoy", label: "Decoy variant", red: "This time Red plants noisy decoy activity beside the real move.", stealth: 3, impact: -2 },
  { id: "offhours", label: "Off-hours variant", red: "This time Red acts off-hours, when staffing and context are thinner.", stealth: 6, impact: 4 },
];
const BLUE_VARIANTS = [
  "Blue correlates this with the previous round before deciding.",
  "Blue checks asset criticality and recent change tickets first.",
  "Blue pivots from this alert into identity and network context.",
  "Blue compares this against the 30-day baseline for the asset.",
];
export function runMatch(scenarioId, seed = 42) {
  const scenario = SCENARIOS[scenarioId];
  if (!scenario) throw new Error(`unknown scenario: ${scenarioId}`);
  const rng = mulberry32(seed);
  let redScore = 0, blueScore = 0, risk = 12, stealthBonus = 0;
  const events = scenario.rounds.map((round, i) => {
    const variant = VARIANTS[Math.floor(rng() * VARIANTS.length)];
    const stealth = Math.max(3, Math.min(95, round.stealth + stealthBonus + variant.stealth + Math.round((rng() - 0.5) * 14)));
    const impact = Math.max(5, Math.min(100, round.impact + variant.impact + Math.round((rng() - 0.5) * 16)));
    const jitter = (rng() - 0.5) * 32;
    const confidence = Math.max(5, Math.min(99, Math.round(76 - stealth * 0.62 + impact * 0.16 + jitter)));
    const detected = confidence >= 42;
    const contained = confidence >= 62;
    const redPoints = detected ? Math.round(impact / 8) : Math.round(impact / 3);
    const bluePoints = contained ? 16 : detected ? 10 : 2;
    redScore += redPoints; blueScore += bluePoints;
    risk = Math.max(0, Math.min(100, risk + (detected ? -6 : impact / 4) + (contained ? -8 : 4)));
    stealthBonus = detected ? Math.min(18, stealthBonus + 6) : Math.max(0, stealthBonus - 4);
    const host = `WS-${["FIN","HR","OPS","DEV","EXEC"][Math.floor(rng()*5)]}-${String(Math.floor(rng()*90)+10)}`;
    const count = Math.floor(rng()*900)+12, windowMin = [3,5,9,15,30,60][Math.floor(rng()*6)];
    const srcIp = `192.0.2.${Math.floor(rng()*220)+10}`;
    const blueVariant = BLUE_VARIANTS[Math.floor(rng() * BLUE_VARIANTS.length)];
    return {
      round: i + 1, ...round, stealth, impact, variant: variant.id, variantLabel: variant.label,
      red: `${round.red} ${variant.red}`,
      telemetry: `${round.telemetry} · host=${host} events=${count} window=${windowMin}m src=${srcIp}`,
      blue: `${round.blue} ${blueVariant}`,
      confidence, detected, contained,
      verdict: contained ? "CONTAINED" : detected ? "DETECTED" : "MISSED",
      redPoints, bluePoints, redScore, blueScore, risk: Math.round(risk),
      sigmaYaml: sigmaRule(round, scenario.name),
      redAdaptation: detected
        ? "Red AI adapts: next move uses more stealth after being spotted."
        : "Red AI adapts: undetected, so it pushes harder on impact.",
    };
  });
  const winner = blueScore >= redScore ? "BLUE" : "RED";
  return {
    scenario: { id: scenario.id, name: scenario.name, tagline: scenario.tagline, asset: scenario.asset },
    seed, events, redScore, blueScore, winner,
    detectionRate: Math.round((events.filter((e) => e.detected).length / events.length) * 100),
    containmentRate: Math.round((events.filter((e) => e.contained).length / events.length) * 100),
    finalRisk: events.at(-1).risk,
    techniques: events.map((e) => e.technique),
  };
}

export function incidentReport(match) {
  const lines = [
    `# Incident Report — ${match.scenario.name}`,
    ``,
    `Asset: ${match.scenario.asset} · Seed: ${match.seed} · Winner: ${match.winner} (Blue ${match.blueScore} — Red ${match.redScore})`,
    `Detection rate: ${match.detectionRate}% · Containment rate: ${match.containmentRate}% · Final risk: ${match.finalRisk}/100`,
    ``,
    `## Timeline`,
    ...match.events.map((e) => `- Round ${e.round} [${e.verdict}] ${e.tactic} / ${e.technique} ${e.name} — confidence ${e.confidence}%. ${e.blue} Containment: ${e.containment}.`),
    ``,
    `## MITRE ATT&CK`,
    match.techniques.join(", "),
    ``,
    `Simulation only: no real systems were attacked. Indicators use documentation ranges.`,
  ];
  return lines.join("\n");
}

// --- v1.1: measurement, coverage and export layer ---
export function runMatchWithDifficulty(scenarioId, seed=42, difficulty="standard"){
  const m = runMatch(scenarioId, seed);
  if(difficulty==="standard") return {...m, difficulty};
  const shift = difficulty==="hard" ? -14 : 12; // hard: stealthier red
  const events = m.events.map(e=>{
    const confidence = Math.max(5, Math.min(99, e.confidence + shift));
    const detected = confidence>=42, contained = confidence>=62;
    return {...e, confidence, detected, contained, verdict: contained?"CONTAINED":detected?"DETECTED":"MISSED"};
  });
  return {...m, difficulty, events,
    detectionRate: Math.round(events.filter(e=>e.detected).length/events.length*100),
    containmentRate: Math.round(events.filter(e=>e.contained).length/events.length*100)};
}
export function benchmark(scenarioId, seeds=500){
  let blueWins=0, det=0, cont=0, risk=0;
  for(let s=1;s<=seeds;s++){ const m=runMatch(scenarioId,s);
    if(m.winner==="BLUE") blueWins++; det+=m.detectionRate; cont+=m.containmentRate; risk+=m.finalRisk; }
  return {scenario:scenarioId, seeds, blueWinRate:+(blueWins/seeds*100).toFixed(1),
    avgDetection:+(det/seeds).toFixed(1), avgContainment:+(cont/seeds).toFixed(1), avgFinalRisk:+(risk/seeds).toFixed(1)};
}
export function coverageMatrix(){
  const tactics={};
  for(const sc of Object.values(SCENARIOS)) for(const r of sc.rounds){
    (tactics[r.tactic] ||= []).push({technique:r.technique, name:r.name, scenario:sc.id, logsource:r.sigma.logsource});
  }
  return tactics;
}
export function sigmaPack(scenarioId){
  const sc=SCENARIOS[scenarioId]; if(!sc) throw new Error(`unknown scenario: ${scenarioId}`);
  return sc.rounds.map(r=>sigmaRule(r, sc.name)).join("\n---\n");
}
export function stixBundle(match){
  const objects=[];
  for(const e of match.events){
    objects.push({type:"attack-pattern", spec_version:"2.1", id:`attack-pattern--arena-${e.technique.toLowerCase().replace(".","-")}`,
      name:e.name, external_references:[{source_name:"mitre-attack", external_id:e.technique,
      url:`https://attack.mitre.org/techniques/${e.technique.replace(".","/")}/`}]});
    objects.push({type:"observed-data", spec_version:"2.1", id:`observed-data--arena-${match.seed}-${e.round}`,
      number_observed:1, first_observed:"2026-12-20T00:00:00Z", last_observed:"2026-12-20T00:00:00Z",
      x_arena_verdict:e.verdict, x_arena_confidence:e.confidence, x_arena_telemetry:e.telemetry});
  }
  return {type:"bundle", id:`bundle--arena-${match.scenario.id}-${match.seed}`, objects};
}

// --- v1.2: Human Analyst Mode — the differentiator ---
// Previous projects detect/triage/visualize. Arena now puts the HUMAN in
// the defender seat: choose a containment decision each round, get scored
// against the AI defender, and receive a Purple Team coach debrief.
const DISTRACTORS = [
  {id:"monitor", label:"Monitor only — collect more telemetry", quality:35, rationale:"Safe, but lets Red keep initiative on high-impact moves."},
  {id:"ticket", label:"Open a ticket for the next shift", quality:15, rationale:"Too slow when impact is unfolding now."},
  {id:"block-all", label:"Block all outbound traffic org-wide", quality:45, rationale:"Stops Red, but causes major business disruption."},
  {id:"ignore", label:"Close as benign / false positive", quality:5, rationale:"Dangerous dismissal without evidence."},
];
export function analystChoices(event){
  const correct = {id:"contain", label:event.containment, quality:100,
    rationale:"Targeted containment matched to this technique and asset."};
  // Deterministic rotation so choices are not always in same position.
  const pool=[correct, DISTRACTORS[event.round % DISTRACTORS.length],
    DISTRACTORS[(event.round+2) % DISTRACTORS.length]];
  const rot = event.round % pool.length;
  return [...pool.slice(rot), ...pool.slice(0,rot)];
}
export function scoreAnalystDecision(event, choiceId){
  const choice = analystChoices(event).find(c=>c.id===choiceId);
  if(!choice) throw new Error(`unknown choice: ${choiceId}`);
  const aiQuality = event.contained ? 100 : event.detected ? 70 : 30;
  const delta = choice.quality - aiQuality;
  return {round:event.round, technique:event.technique, choiceId, label:choice.label,
    quality:choice.quality, aiQuality, delta,
    grade: choice.quality>=90?"EXCELLENT":choice.quality>=60?"GOOD":choice.quality>=35?"RISKY":"POOR",
    rationale:choice.rationale,
    coach: delta>0 ? "You beat the AI defender this round."
      : delta===0 ? "You matched the AI defender."
      : "The AI defender chose better here — review its containment."};
}
export function coachDebrief(match, decisions){
  const scored = decisions.map(d=>scoreAnalystDecision(match.events[d.round-1], d.choiceId));
  const avg = scored.length ? Math.round(scored.reduce((s,d)=>s+d.quality,0)/scored.length) : 0;
  const beatAi = scored.filter(d=>d.delta>0).length;
  const weak = scored.filter(d=>d.quality<60);
  return {decisions:scored, analystScore:avg, roundsPlayed:scored.length,
    beatAiRounds:beatAi,
    verdict: avg>=85?"Tier-2 ready decision-making":avg>=65?"Solid Tier-1, sharpen containment":avg>=40?"Developing — slow down on impact rounds":"Needs coaching — revisit verdict evidence",
    focusAreas: weak.map(d=>`${d.technique}: ${d.rationale}`),
    purpleLesson: "Purple Team lesson: detection without a matched containment decision still loses ground. Every alert needs an owner, an action, and a clock."};
}
// What-if branching: what if Blue had contained at round N?
export function whatIfContainedAt(match, round){
  let risk=12, red=0;
  for(const e of match.events){
    if(e.round<round){ risk=e.risk; red+=e.redPoints; }
    else if(e.round===round){ risk=Math.max(0,risk-18); red+=Math.round(e.impact/12); }
    else { risk=Math.max(0,risk-4); red+=Math.round(e.impact/16); }
  }
  return {containAtRound:round, projectedFinalRisk:Math.round(risk),
    actualFinalRisk:match.finalRisk, riskSaved:match.finalRisk-Math.round(risk),
    projectedRedScore:red, actualRedScore:match.redScore};
}
export function navigatorLayer(match){
  return {name:`Arena — ${match.scenario.name} (seed ${match.seed})`,
    versions:{attack:"14", navigator:"4.9.1", layer:"4.5"},
    domain:"enterprise-attack",
    description:"Generated by AI Red vs Blue Arena. Score = Blue confidence; comment = verdict.",
    techniques: match.events.map(e=>({techniqueID:e.technique, tactic:e.tactic.toLowerCase().replaceAll(" ","-"),
      score:e.confidence, comment:`${e.verdict} — ${e.containment}`, enabled:true})),
    gradient:{colors:["#ff3355","#ffb020","#2ee6a8"], minValue:0, maxValue:100},
    legendItems:[{label:"Missed",color:"#ff3355"},{label:"Detected",color:"#ffb020"},{label:"Contained",color:"#2ee6a8"}]};
}

// --- v3.0: Academy, Campaign, Community, Wazuh, Tier-2, Two-Player ---
// Two fresh scenarios: credential phishing (the #1 real entry point) and
// AI-agent hijack (the 2026 entry point most student projects ignore).
SCENARIOS.phishing = {
  id: "phishing", name: "Phishing → BEC", tagline: "One click to mailbox takeover and payment fraud",
  asset: "Executive assistant mailbox + finance approvals",
  rounds: [
    { tactic: "Reconnaissance", technique: "T1598.003", name: "Spearphishing Link (Recon)", red: "Harvests org chart and vendor names from public posts.", telemetry: "Mail gateway: lookalike domain registered 2 days ago, SPF fail", node: "identity", stealth: 60, impact: 25, sigma: { logsource: "mail_gateway", selection: { AuthenticationResults: "*spf=fail*" } }, blue: "New-domain + SPF fail + executive targeting raises the lure score.", containment: "Block lookalike domain + warn targeted users" },
    { tactic: "Initial Access", technique: "T1566.002", name: "Spearphishing Link", red: "Sends a fake MFA-expiry link to the executive assistant.", telemetry: "URL click from mailbox, redirect chain to credential page on rare domain", node: "endpoint", stealth: 45, impact: 55, sigma: { logsource: "proxy", selection: { "c-uri": "*mfa-verify.example.invalid*" } }, blue: "Time-of-click URL detonation flags the credential harvester.", containment: "Purge message org-wide + reset clicked users" },
    { tactic: "Credential Access", technique: "T1056.003", name: "Web Portal Capture", red: "Harvests password and session cookie via adversary-in-the-middle proxy.", telemetry: "Successful MFA from new ASN minutes after password entry", node: "identity", stealth: 38, impact: 80, sigma: { logsource: "azure_signin", selection: { RiskEventType: "anonymizedIPAddress" } }, blue: "Token replay from a new ASN breaks the session binding.", containment: "Revoke sessions + require phishing-resistant MFA" },
    { tactic: "Persistence", technique: "T1137.006", name: "Add-ins / Mailbox Rule Persistence", red: "Adds a hidden forwarding rule and a malicious add-in.", telemetry: "New-InboxRule external forward; add-in consent by single user", node: "cloud", stealth: 64, impact: 65, sigma: { logsource: "exchange_audit", selection: { Operation: "New-InboxRule" } }, blue: "External forward + consent grant in one session is BEC persistence.", containment: "Remove rule/add-in + audit consent grants" },
    { tactic: "Discovery", technique: "T1087.002", name: "Domain Account Discovery", red: "Searches the mailbox for invoices, IBANs and approval chains.", telemetry: "Mailbox search terms: invoice, IBAN, payment, urgent — 300 hits", node: "data", stealth: 52, impact: 50, sigma: { logsource: "exchange_audit", selection: { Operation: "SearchQueryInitiated" } }, blue: "Search-term pattern matches payment-fraud preparation.", containment: "Freeze mailbox search + preserve audit trail" },
    { tactic: "Lateral Movement", technique: "T1078.002", name: "Valid Domain Account", red: "Uses the session to message finance as the real assistant.", telemetry: "Internal mail from real account, new device, unusual hour", node: "identity", stealth: 42, impact: 78, sigma: { logsource: "azure_signin", selection: { DeviceDetail: "new" } }, blue: "Impossible device + hour anomaly on a finance-adjacent account.", containment: "Step-up auth + notify finance out of band" },
    { tactic: "Collection", technique: "T1114.003", name: "Email Forwarding Collection", red: "Silently collects every invoice thread for a week.", telemetry: "Forwarding rule volume 40 msgs/day to external address", node: "data", stealth: 58, impact: 72, sigma: { logsource: "exchange_audit", selection: { Operation: "Set-InboxRule" } }, blue: "Rule-volume baseline breach exposes the collection channel.", containment: "Disable forwarding + scope exposed threads" },
    { tactic: "Impact", technique: "T1657", name: "Financial Theft (BEC)", red: "Injects a changed-IBAN invoice into a real thread.", telemetry: "Reply in thread, new IBAN, lookalike display name, urgent tone", node: "data", stealth: 35, impact: 96, sigma: { logsource: "mail_gateway", selection: { Subject: "*updated bank details*" } }, blue: "IBAN-change model holds payment and demands voice verification.", containment: "Hold payment + verify by known phone number" },
  ],
};
SCENARIOS.agenthijack = {
  id: "agenthijack", name: "AI Agent Hijack", tagline: "Prompt injection to tool abuse and data theft",
  asset: "Customer-support AI agent with CRM + ticketing tools",
  rounds: [
    { tactic: "Reconnaissance", technique: "T1595.002", name: "Vulnerability Scanning (Agent Probing)", red: "Probes the support agent for its tools and guardrails.", telemetry: "200 probe prompts: tool list, system prompt, refusal boundaries", node: "cloud", stealth: 55, impact: 30, sigma: { logsource: "ai_gateway", selection: { PromptClass: "recon" } }, blue: "Probe-pattern classifier flags systematic guardrail mapping.", containment: "Rate-limit session + tighten refusal policy" },
    { tactic: "Initial Access", technique: "T1190", name: "Prompt Injection via Ticket", red: "Hides instructions inside a support ticket the agent reads.", telemetry: "Ticket body contains instruction override + encoded payload", node: "cloud", stealth: 62, impact: 60, sigma: { logsource: "ai_gateway", selection: { InjectionScore: "high" } }, blue: "Untrusted-content boundary: ticket text is data, not instructions.", containment: "Quarantine ticket + strip injected instructions" },
    { tactic: "Execution", technique: "T1059.009", name: "AI Tool Abuse (Cloud API)", red: "Agent calls the CRM export tool it should never call for guests.", telemetry: "Tool call crm.export by guest session, no approval step", node: "server", stealth: 40, impact: 82, sigma: { logsource: "ai_gateway", selection: { ToolName: "crm.export" } }, blue: "Tool allow-list per role blocks export for unauthenticated sessions.", containment: "Disable tool for guest role + require human approval" },
    { tactic: "Credential Access", technique: "T1552.001", name: "Secrets in Agent Context", red: "Asks the agent to repeat config it was given, leaking an API key name.", telemetry: "Response contains key identifier pattern, redaction missed", node: "identity", stealth: 48, impact: 78, sigma: { logsource: "ai_gateway", selection: { ResponseClass: "secret-pattern" } }, blue: "Output DLP catches secret-shaped strings before delivery.", containment: "Rotate exposed key + add output redaction" },
    { tactic: "Privilege Escalation", technique: "T1078.004", name: "Agent Service-Account Abuse", red: "Rides the agent's over-privileged service account into billing.", telemetry: "Service account reads billing API outside support scope", node: "identity", stealth: 44, impact: 88, sigma: { logsource: "azure_audit", selection: { OperationName: "List billing" } }, blue: "Scope anomaly: support agent touching billing is never benign.", containment: "Scope service account to least privilege" },
    { tactic: "Collection", technique: "T1005", name: "CRM Data Collection", red: "Bulk-reads customer records through legitimate agent queries.", telemetry: "5,000 record reads/hour vs baseline 80, one session", node: "data", stealth: 50, impact: 85, sigma: { logsource: "ai_gateway", selection: { ToolName: "crm.read" } }, blue: "Volume anomaly per session exposes collection disguised as support.", containment: "Cap reads/session + alert on bulk access" },
    { tactic: "Exfiltration", technique: "T1567.002", name: "Exfiltration via Agent Reply", red: "Encodes stolen records into a support reply with a link.", telemetry: "Reply contains encoded blob + external storage link", node: "data", stealth: 46, impact: 90, sigma: { logsource: "ai_gateway", selection: { ResponseClass: "encoded-blob" } }, blue: "Egress DLP on agent output blocks encoded payloads and rare links.", containment: "Block reply + open privacy review" },
    { tactic: "Impact", technique: "T1496", name: "Resource Hijacking (Token Burn)", red: "Loops the agent to burn LLM tokens and deny service.", telemetry: "Token spend 40x baseline, recursive tool calls, cost alarm", node: "cloud", stealth: 25, impact: 70, sigma: { logsource: "ai_gateway", selection: { CostAnomaly: "high" } }, blue: "Budget circuit-breaker kills the loop and preserves evidence.", containment: "Trip cost breaker + cap tokens/session" },
  ],
};

export const LESSONS = {
  "Reconnaissance": { why: "Attackers map before they strike. Early recon detection is the cheapest win in SOC.", checkNext: "Correlate source ASN/domain age across mail, proxy and IdP logs.", mistake: "Treating recon as noise because nothing 'happened' yet." },
  "Initial Access": { why: "The first foothold decides the whole incident cost. Minutes matter here.", checkNext: "Find every host/user that touched the same lure, URL or file hash.", mistake: "Cleaning one host without scoping who else clicked." },
  "Execution": { why: "Code execution turns a lure into control. Parent-child process trees tell the story.", checkNext: "Walk the process tree up to the parent and down to children.", mistake: "Killing the process before capturing command line and hash." },
  "Persistence": { why: "Persistence means reboot/remediation will not evict the attacker.", checkNext: "Hunt the same mechanism (Run key, rule, task) fleet/tenant-wide.", mistake: "Removing one artifact without hunting its siblings." },
  "Privilege Escalation": { why: "Higher privilege multiplies blast radius and hides the attacker in admin noise.", checkNext: "Verify the change against tickets, PIM approvals and change windows.", mistake: "Assuming admin activity is legitimate because it used admin tools." },
  "Defense Evasion": { why: "Evasion is a confession: benign software rarely hides this hard.", checkNext: "Look for what the evasion is protecting — usually the next stage.", mistake: "Closing evasion alerts as 'suspicious but harmless'." },
  "Credential Access": { why: "Stolen credentials outlive malware removal. Identity is the new perimeter.", checkNext: "Force reset + revoke tokens for every exposed account, then hunt reuse.", mistake: "Resetting the password but leaving refresh tokens alive." },
  "Discovery": { why: "Discovery reveals attacker intent: what they search is what they want.", checkNext: "Record search terms/targets — they predict the impact stage.", mistake: "Ignoring enumeration because it is 'only reads'." },
  "Lateral Movement": { why: "Fan-out from one host/account is one of the highest-fidelity signals in SOC.", checkNext: "Graph source → destinations; segment first, investigate second.", mistake: "Investigating each destination as a separate incident." },
  "Collection": { why: "Collection precedes extortion. Volume vs baseline is the tell.", checkNext: "Quantify what was accessed; legal/privacy may need the scope.", mistake: "Blocking exfiltration without scoping what was collected." },
  "Command and Control": { why: "C2 is the attacker's remote control. Periodicity and entropy betray it.", checkNext: "Sinkhole, then hunt every host resolving the same domain.", mistake: "Blocking the domain before identifying all infected hosts." },
  "Exfiltration": { why: "Once data leaves, it cannot be un-leaked. Egress control is last-line defense.", checkNext: "Preserve egress logs and payload samples for legal/notification.", mistake: "Stopping the transfer without preserving evidence." },
  "Impact": { why: "Impact is where business loss happens — encryption, fraud, destruction.", checkNext: "Freeze, preserve, and verify backups/payments out of band.", mistake: "Paying/restoring before evicting persistence and credentials." },
};
export function lessonFor(event) {
  return LESSONS[event.tactic] || { why: "Every technique leaves telemetry; verdicts need evidence.", checkNext: "Pivot on user, host, hash and destination.", mistake: "Acting on the alert title alone." };
}
export function quizFor(event) {
  const lesson = lessonFor(event);
  const options = [
    { id: "a", label: lesson.checkNext },
    { id: "b", label: "Close the alert — the title alone proves it is benign" },
    { id: "c", label: "Wait for the next shift and hope it resolves" },
  ];
  const rot = event.round % 3;
  return { question: `Round ${event.round} (${event.technique} ${event.name}): what is the best next analyst step?`,
    options: [...options.slice(rot), ...options.slice(0, rot)], correctId: "a", explanation: lesson.why };
}
export function gradeQuiz(event, choiceId) {
  const q = quizFor(event);
  return { correct: choiceId === q.correctId, explanation: q.explanation, mistakeToAvoid: lessonFor(event).mistake };
}
export function analystRank(analystScore, roundsPlayed) {
  const xp = Math.round(analystScore * Math.max(1, roundsPlayed) / 8);
  const level = xp >= 90 ? "Purple Team Lead" : xp >= 75 ? "Tier-2 Hunter" : xp >= 55 ? "Tier-1 Analyst" : xp >= 35 ? "SOC Trainee" : "Rookie";
  return { xp, level, nextLevelAt: xp >= 90 ? null : xp >= 75 ? 90 : xp >= 55 ? 75 : xp >= 35 ? 55 : 35 };
}
export function leaderboardEntry(name, match, decisions) {
  const d = coachDebrief(match, decisions);
  return { name: String(name || "Analyst").slice(0, 24), scenario: match.scenario.id, seed: match.seed,
    analystScore: d.analystScore, rank: analystRank(d.analystScore, d.roundsPlayed).level,
    blueScore: match.blueScore, redScore: match.redScore, winner: match.winner };
}
export function sortLeaderboard(entries) {
  return [...entries].sort((a, b) => b.analystScore - a.analystScore || b.blueScore - a.blueScore).slice(0, 10);
}
export function dailyChallenge(dateStr) {
  const ids = Object.keys(SCENARIOS);
  let h = 0; for (const ch of String(dateStr)) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return { date: dateStr, scenario: ids[h % ids.length], seed: (h % 90000) + 1000,
    difficulty: ["easy", "standard", "hard"][h % 3] };
}
export function recruiterReport(match, decisions = []) {
  const d = coachDebrief(match, decisions);
  const rank = analystRank(d.analystScore, d.roundsPlayed);
  return [
    `# Recruiter Report — AI Red vs Blue Arena`, ``,
    `Scenario: ${match.scenario.name} · Seed: ${match.seed} · Result: ${match.winner} (Blue ${match.blueScore} — Red ${match.redScore})`,
    `Detection ${match.detectionRate}% · Containment ${match.containmentRate}% · Final org risk ${match.finalRisk}/100`,
    `Analyst score: ${d.analystScore}/100 (${rank.level}, ${rank.xp} XP) · Beat AI in ${d.beatAiRounds}/${d.roundsPlayed} rounds`,
    `Verdict: ${d.verdict}`, ``,
    `## Decision quality`,
    ...(d.decisions.length ? d.decisions.map(x => `- Round ${x.round} ${x.technique}: ${x.grade} ${x.quality}/100 — ${x.label}`) : ["- No human decisions recorded (spectator match)."]),
    ``, `## Focus areas`, ...(d.focusAreas.length ? d.focusAreas.map(f => `- ${f}`) : ["- None — clean run."]),
    ``, `## Techniques faced`, match.techniques.join(", "),
    ``, `Honest scope: deterministic simulation, seeded and replayable. No real systems attacked.`,
  ].join("\n");
}
// Wazuh bridge: parse real alerts.json lines into arena-shaped events, and
// export a Wazuh local rule for an arena round.
export function parseWazuhAlerts(text) {
  const out = [];
  for (const line of String(text).split(/\n+/).map(s => s.trim()).filter(Boolean)) {
    let a; try { a = JSON.parse(line); } catch { continue; }
    const rule = a?.rule;
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) continue;
    const level = typeof rule.level === "string" && /^\d{1,2}$/.test(rule.level)
      ? Number(rule.level) : rule.level;
    if (!Number.isInteger(level) || level < 0 || level > 16) continue;
    const ids = rule.mitre?.id;
    const mitre = (Array.isArray(ids) ? ids : [ids])
      .filter(id => typeof id === "string" && /^T\d{4}(?:\.\d{3})?$/.test(id));
    out.push({
      ruleId: typeof rule.id === "string" || Number.isSafeInteger(rule.id) ? rule.id : null,
      level, mitre,
      description: typeof rule.description === "string" && rule.description || "Wazuh alert",
      agent: typeof a.agent?.name === "string" && a.agent.name || "manager",
      timestamp: typeof a.timestamp === "string" ? a.timestamp : null,
      verdict: level >= 10 ? "CONTAINED" : level >= 7 ? "DETECTED" : "MISSED"
    });
  }
  return out;
}
export function wazuhRuleXml(event, id = 100201) {
  const esc = s => String(s).replace(/[<>&]/g, "");
  return `<group name="arena,${esc(event.tactic.toLowerCase().replaceAll(" ", "_"))},">\n  <rule id="${id}" level="${event.impact >= 85 ? 12 : event.impact >= 65 ? 10 : 7}">\n    <description>Arena: ${esc(event.name)} (${esc(event.technique)})</description>\n    <mitre><id>${esc(event.technique)}</id></mitre>\n    <group>arena_simulation,</group>\n  </rule>\n</group>`;
}
// Two-player pass-and-play: Red picks aggression, Blue picks containment.
export function twoPlayerRound(event, redChoice, blueChoiceId) {
  const aggression = { stealth: { stealth: 15, impact: -10 }, balanced: { stealth: 0, impact: 0 }, loud: { stealth: -15, impact: 15 } }[redChoice];
  if (!aggression) throw new Error(`unknown red choice: ${redChoice}`);
  const blue = scoreAnalystDecision(event, blueChoiceId);
  const redPoints = Math.max(0, Math.round((event.impact + aggression.impact) / (blue.quality >= 90 ? 10 : blue.quality >= 60 ? 6 : 3)));
  const bluePoints = Math.round(blue.quality / 6);
  return { round: event.round, redChoice, blueChoiceId, redPoints, bluePoints,
    winner: bluePoints >= redPoints ? "BLUE" : "RED", coach: blue.coach };
}
// Community scenarios: validated import, simulation-only fields.
// Encode plain text for HTML text and quoted attribute contexts, independently
// of input validation. Community descriptions may contain punctuation.
export const escapeHtml = (value) => String(value).replace(/[&<>"']/g, c =>
  ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"}[c]));

export function validateCommunityScenario(obj) {
  const errors = [];
  const record = v => !!v && typeof v === "object" && !Array.isArray(v);
  const textField = v => typeof v === "string" && v.trim().length > 0;
  const numberField = v => typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 100;
  if (!record(obj)) return { ok: false, errors: ["not an object"] };
  if (typeof obj.id !== "string" || !/^[a-z0-9-]{3,32}$/.test(obj.id)) errors.push("id must be slug 3-32 chars");
  if (![obj.name, obj.tagline, obj.asset].every(textField)) errors.push("name/tagline/asset must be nonempty strings");
  if (!Array.isArray(obj.rounds) || obj.rounds.length !== 8) errors.push("exactly 8 rounds required");
  else for (const [i, r] of obj.rounds.entries()) {
    if (!record(r)) { errors.push(`round ${i + 1}: not an object`); continue; }
    if (typeof r.technique !== "string" || !/^T\d{4}(\.\d{3})?$/.test(r.technique)) errors.push(`round ${i + 1}: bad technique id`);
    if (![r.tactic, r.name, r.red, r.telemetry, r.blue, r.containment].every(textField)) errors.push(`round ${i + 1}: text fields must be nonempty strings`);
    if (!numberField(r.stealth) || !numberField(r.impact)) errors.push(`round ${i + 1}: stealth/impact 0-100`);
    if (!record(r.sigma) || !textField(r.sigma.logsource) || !record(r.sigma.selection)) errors.push(`round ${i + 1}: sigma required`);
  }
  // Imported text is rendered as text or escaped at every HTML sink. A character
  // denylist here breaks valid export/import round trips (for example "->").
  const text = JSON.stringify(obj);
  if (/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(text.replaceAll("192.0.2.", "").replaceAll("198.51.100.", "").replaceAll("203.0.113.", "")))
    errors.push("only documentation IP ranges allowed");
  return { ok: errors.length === 0, errors };
}
export function importCommunityScenario(obj) {
  const v = validateCommunityScenario(obj);
  if (!v.ok) throw new Error(`invalid community scenario: ${v.errors.join("; ")}`);
  SCENARIOS[obj.id] = obj;
  return obj.id;
}
// Tier-2 investigation: evidence pivots with one defensible answer each.
export function tier2Investigation(match) {
  const missed = match.events.filter(e => !e.detected);
  const worst = [...match.events].sort((a, b) => b.impact - a.impact)[0];
  return { questions: [
    { id: "scope", question: "What is the correct scoping pivot first?",
      options: ["Same user/host/hash across all logs", "Only the alerting host", "Wait for more alerts"], correct: 0 },
    { id: "worst", question: `Which round carried the highest impact?`,
      options: match.events.slice(0, 3).map(e => `Round ${e.round} ${e.technique}`).concat([`Round ${worst.round} ${worst.technique}`]).filter((v, i, a) => a.indexOf(v) === i).slice(0, 4),
      correctText: `Round ${worst.round} ${worst.technique}` },
    { id: "missed", question: "How many rounds were MISSED and need hunting?",
      options: [String(missed.length), "0", "8"], correct: 0 },
    { id: "verdict", question: "Defensible Tier-2 verdict requires…",
      options: ["Timeline + IOCs + containment proof", "Alert title only", "Vendor severity alone"], correct: 0 },
  ], missedRounds: missed.map(e => e.round), worstRound: worst.round };
}
export function scoreTier2(match, answers) {
  const inv = tier2Investigation(match);
  let correct = 0;
  inv.questions.forEach((q, i) => {
    const a = answers[i];
    if (q.correctText ? q.options[a] === q.correctText : a === q.correct) correct++;
  });
  return { correct, total: inv.questions.length, score: Math.round(correct / inv.questions.length * 100),
    verdict: correct === inv.questions.length ? "Tier-2 investigation: defensible" : "Keep hunting — evidence chain incomplete" };
}
// Defense budget & tool selection (campaign layer).
export const UPGRADES = [
  { id: "edr", name: "EDR coverage", cost: 30, boost: 8, covers: "endpoint" },
  { id: "siem", name: "SIEM tuning + Sigma pack", cost: 25, boost: 6, covers: "all" },
  { id: "mfa", name: "Phishing-resistant MFA", cost: 20, boost: 10, covers: "identity" },
  { id: "dlp", name: "Egress DLP", cost: 20, boost: 9, covers: "data" },
  { id: "segmentation", name: "Network segmentation", cost: 25, boost: 7, covers: "server" },
  { id: "ai-guardrails", name: "AI guardrails + tool allow-list", cost: 20, boost: 10, covers: "cloud" },
];
export function runCampaign(seed = 42, upgradeIds = [], budget = 100) {
  const chosen = UPGRADES.filter(u => upgradeIds.includes(u.id));
  const spent = chosen.reduce((s, u) => s + u.cost, 0);
  if (spent > budget) throw new Error(`over budget: ${spent}/${budget}`);
  let cumulativeRisk = 12, blueTotal = 0, redTotal = 0;
  const legs = Object.keys(SCENARIOS).map((id, i) => {
    const m = runMatch(id, seed + i * 1000);
    const events = m.events.map(e => {
      const boost = chosen.filter(u => u.covers === "all" || u.covers === e.node).reduce((s, u) => s + u.boost, 0);
      const confidence = Math.max(5, Math.min(99, e.confidence + boost));
      return { ...e, confidence, detected: confidence >= 42, contained: confidence >= 62 };
    });
    const det = Math.round(events.filter(e => e.detected).length / events.length * 100);
    const cont = Math.round(events.filter(e => e.contained).length / events.length * 100);
    cumulativeRisk = Math.max(0, Math.min(100, cumulativeRisk + (m.finalRisk - 40) / 3 - cont / 10));
    blueTotal += m.blueScore; redTotal += m.redScore;
    return { scenario: id, detectionRate: det, containmentRate: cont, winner: m.winner, finalRisk: m.finalRisk };
  });
  return { seed, budget, spent, remaining: budget - spent, upgrades: chosen.map(u => u.id), legs,
    blueTotal, redTotal, campaignRisk: Math.round(cumulativeRisk),
    grade: cumulativeRisk < 25 ? "Resilient" : cumulativeRisk < 50 ? "Defended" : cumulativeRisk < 75 ? "Exposed" : "Breached" };
}
// Detection tuning lab: threshold vs precision/recall tradeoff, measured.
export function tuningLab(scenarioId, threshold = 42, seeds = 200) {
  let tp = 0, fn = 0;
  for (let s = 1; s <= seeds; s++) for (const e of runMatch(scenarioId, s).events)
    (e.confidence >= threshold ? tp++ : fn++);
  // Benign baseline: deterministic pseudo-confidence for benign events.
  let fp = 0, tn = 0; const rng = mulberry32(1234);
  for (let i = 0; i < seeds * 8; i++) { const c = Math.round(rng() * 70); (c >= threshold ? fp++ : tn++); }
  return { scenario: scenarioId, threshold, tp, fn, fp, tn,
    recall: +(tp / (tp + fn) * 100).toFixed(1), precision: +(tp / Math.max(1, tp + fp) * 100).toFixed(1),
    falsePositiveRate: +(fp / (fp + tn) * 100).toFixed(1) };
}
export function shareCode(match, decisions = []) {
  const raw = [match.scenario.id, match.seed, decisions.map(d => `${d.round}:${d.choiceId}`).join(",")].join("|");
  return btoa(raw).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
export function parseShareCode(code) {
  // Eight decisions and a 32-character scenario slug fit within 256 encoded characters.
  if (typeof code !== "string" || code.length > 256 || !/^[A-Za-z0-9_-]+$/.test(code)) {
    throw new Error("Invalid replay code");
  }
  const fields = atob(code.replaceAll("-", "+").replaceAll("_", "/")).split("|");
  const [scenario, seed, encoded] = fields;
  if (fields.length !== 3 || !Object.hasOwn(SCENARIOS, scenario) || !/^[1-9]\d{0,5}$/.test(seed)) {
    throw new Error("Invalid replay scenario or seed");
  }
  const seen = new Set();
  const decisions = [];
  for (const entry of encoded ? encoded.split(",") : []) {
    const parts = /^([1-8]):([a-z-]+)$/.exec(entry);
    if (!parts) throw new Error("Invalid replay decision");
    const round = Number(parts[1]);
    const choiceId = parts[2];
    if (seen.has(round) || !analystChoices({round}).some(choice => choice.id === choiceId)) {
      throw new Error("Invalid or duplicate replay choice");
    }
    seen.add(round);
    decisions.push({round, choiceId});
  }
  return { scenario, seed: Number(seed), decisions };
}
