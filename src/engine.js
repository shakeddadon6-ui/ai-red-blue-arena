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
export function runMatch(scenarioId, seed = 42) {
  const scenario = SCENARIOS[scenarioId];
  if (!scenario) throw new Error(`unknown scenario: ${scenarioId}`);
  const rng = mulberry32(seed);
  let redScore = 0, blueScore = 0, risk = 12, stealthBonus = 0;
  const events = scenario.rounds.map((round, i) => {
    const stealth = Math.min(95, round.stealth + stealthBonus);
    const jitter = (rng() - 0.5) * 18;
    const confidence = Math.max(5, Math.min(99, Math.round(76 - stealth * 0.62 + round.impact * 0.16 + jitter)));
    const detected = confidence >= 42;
    const contained = confidence >= 62;
    const redPoints = detected ? Math.round(round.impact / 8) : Math.round(round.impact / 3);
    const bluePoints = contained ? 16 : detected ? 10 : 2;
    redScore += redPoints; blueScore += bluePoints;
    risk = Math.max(0, Math.min(100, risk + (detected ? -6 : round.impact / 4) + (contained ? -8 : 4)));
    stealthBonus = detected ? Math.min(18, stealthBonus + 6) : Math.max(0, stealthBonus - 4);
    return {
      round: i + 1, ...round, stealth, confidence, detected, contained,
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
