import { useState } from 'react';

import { Link } from 'react-router-dom';

import { Navbar } from '@/components/layout/Navbar';

import { Footer } from '@/components/layout/Footer';

import { NetworkGraphic } from '@/components/landing/NetworkGraphic';

import { Reveal, Stagger, DriftBackground } from '@/design/motion-kit';



export function LandingPage() {

  const [openFaq, setOpenFaq] = useState<number | null>(null);



  const toggleFaq = (idx: number) => {

    setOpenFaq((curr) => (curr === idx ? null : idx));

  };



  return (

    <div className="relative min-h-screen flex flex-col bg-[var(--bg-base)] text-[var(--text-primary)]">

      <DriftBackground />

      <Navbar />



      <main className="flex-1 pt-20 relative z-10">

        {/* ================================================================== */}

        {/* 1. HERO SECTION */}

        {/* ================================================================== */}

        <section className="flex flex-col justify-center px-6 pt-4 pb-12 max-w-[1280px] mx-auto text-center">

          <Reveal delayMs={100}>

            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-[var(--bg-surface)] border border-[var(--border-subtle)] font-mono text-xs text-[var(--text-secondary)] mb-4">

              <span className="w-2 h-2 rounded-full bg-[var(--sev-low)]" />

              <span>OT DEFENSE INGESTION TESTBED • PORT 502</span>

            </div>

          </Reveal>



          <Reveal delayMs={200}>

            <h1 className="text-[52px] sm:text-[84px] lg:text-[142px] font-bold tracking-[-0.062em] max-w-6xl mx-auto leading-[0.85] mb-4">

              Explainable Anomaly Detection for{' '}

              <span

                style={{ fontFamily: "'Instrument Serif', serif" }}

                className="italic font-normal text-[var(--accent-primary)]"

              >

                Modbus

              </span>{' '}

              Networks.

            </h1>

          </Reveal>



          <Reveal delayMs={300}>

            {/* Citation: Prajwal_STC_Seminar_Report_Modbus.docx §1.1 ("no authentication, no authorization and no encryption") */}

            <p className="text-[17.6px] leading-[1.62] text-[var(--text-secondary)] max-w-2xl mx-auto mb-6">

              Deep packet inspection, hybrid multi-engine anomaly detection, and explainable forensic telemetry for industrial Modbus TCP traffic.

            </p>

          </Reveal>



          <Reveal delayMs={400}>

            <div className="flex flex-wrap items-center justify-center gap-4 mb-6">

              <Link

                to="/console"

                className="px-6 py-3 rounded-full bg-[var(--accent-primary)] text-[#0B0E14] font-display font-semibold text-sm tracking-wide hover:brightness-110 active:scale-95 transition-all no-underline shadow-md"

              >

                Launch Console →

              </Link>

              <a

                href="#pipeline"

                className="px-6 py-3 rounded-full bg-[var(--bg-surface)] border border-[var(--border-ui)] text-[var(--text-primary)] font-display font-medium text-sm hover:border-[var(--accent-primary)] transition-all no-underline"

              >

                How It Works

              </a>

            </div>

          </Reveal>



          <Reveal delayMs={500}>

            <div className="max-w-lg mx-auto">

              <NetworkGraphic />

            </div>

          </Reveal>

        </section>



        {/* ================================================================== */}

        {/* 2. THE PROBLEM */}

        {/* ================================================================== */}

        <section id="problem" className="py-20 px-6 max-w-[1280px] mx-auto border-t border-[var(--border-subtle)]">

          <div className="text-center max-w-2xl mx-auto mb-16">

            <span className="font-mono text-xs text-[var(--accent-primary)] tracking-wider uppercase font-semibold">

              Root Vulnerabilities

            </span>

            <h2 className="text-[36px] sm:text-[52px] lg:text-[76px] font-bold mt-2 leading-[0.95] tracking-tight">

              Why Modbus TCP Requires Specialized Deep Inspection

            </h2>

          </div>



          <Stagger className="grid grid-cols-1 md:grid-cols-3 gap-6">

            {/* Card 1: Prajwal_STC_Seminar_Report_Modbus.docx §1.1 ("no authentication, no authorization and no encryption") */}

            <div className="p-8 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--border-ui)] transition-colors flex flex-col justify-between">

              <div>

                <div className="w-10 h-10 rounded-lg bg-[rgba(248,113,113,0.1)] text-[var(--sev-critical)] flex items-center justify-center font-mono font-bold text-sm mb-4">

                  01

                </div>

                <h3 className="text-lg font-semibold mb-2">Unprotected Protocol Baseline</h3>

                <p className="text-sm text-[var(--text-secondary)] leading-relaxed">

                  Traditional Modbus has no authentication, no authorization and no encryption, leaving default port 502 completely unprotected.

                </p>

              </div>

              <div className="mt-6 pt-4 border-t border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-muted)]">

                Seminar Report §1.1

              </div>

            </div>



            {/* Card 2: Prajwal_STC_Seminar_Report_Modbus.docx §1.2 bullet "Unprotected protocol" ("unauthorized Modbus commands can change PLC registers or control industrial processes") */}

            <div className="p-8 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--border-ui)] transition-colors flex flex-col justify-between">

              <div>

                <div className="w-10 h-10 rounded-lg bg-[rgba(251,146,60,0.1)] text-[var(--sev-high)] flex items-center justify-center font-mono font-bold text-sm mb-4">

                  02

                </div>

                <h3 className="text-lg font-semibold mb-2">Unauthorized Command Injection</h3>

                <p className="text-sm text-[var(--text-secondary)] leading-relaxed">

                  Unauthorized Modbus commands can change PLC registers or control industrial processes, and devices can be spoofed because identity is never verified.

                </p>

              </div>

              <div className="mt-6 pt-4 border-t border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-muted)]">

                Seminar Report §1.2 ("Unprotected protocol")

              </div>

            </div>



            {/* Card 3: Prajwal_STC_Seminar_Report_Modbus.docx §1.2 bullet "Unknown attacks" ("fixed-rule approaches miss behaviour they were not written for") */}

            <div className="p-8 rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] hover:border-[var(--border-ui)] transition-colors flex flex-col justify-between">

              <div>

                <div className="w-10 h-10 rounded-lg bg-[rgba(251,191,36,0.1)] text-[var(--sev-medium)] flex items-center justify-center font-mono font-bold text-sm mb-4">

                  03

                </div>

                <h3 className="text-lg font-semibold mb-2">Fixed-Rule Signature Blindspots</h3>

                <p className="text-sm text-[var(--text-secondary)] leading-relaxed">

                  Traditional security mechanisms struggle with unusual communication patterns, and fixed-rule approaches miss behaviour they were not written for.

                </p>

              </div>

              <div className="mt-6 pt-4 border-t border-[var(--border-subtle)] font-mono text-[11px] text-[var(--text-muted)]">

                Seminar Report §1.2 ("Unknown attacks")

              </div>

            </div>

          </Stagger>

        </section>



        {/* ================================================================== */}

        {/* 3. 6-STEP PIPELINE */}

        {/* ================================================================== */}

        <section id="pipeline" className="py-20 px-6 max-w-[1280px] mx-auto border-t border-[var(--border-subtle)]">

          <div className="text-center max-w-2xl mx-auto mb-16">

            <span className="font-mono text-xs text-[var(--accent-primary)] tracking-wider uppercase font-semibold">

              End-to-End Architecture

            </span>

            <h2 className="text-[36px] sm:text-[52px] lg:text-[76px] font-bold mt-2 leading-[0.95] tracking-tight">

              6-Stage Detection & Mitigation Pipeline

            </h2>

          </div>



          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">

            {[

              {

                step: '01',

                title: 'High-Speed Ingestion',

                desc: 'Fast struct-based PCAP parser and zero-copy live socket reader streaming TCP port 502 traffic.',

                source: 'Report §3.2.1',

              },

              {

                step: '02',

                title: 'MBAP Protocol Decoder',

                desc: 'Unpacks transaction ID, unit ID, function code, memory family, and payload byte length.',

                source: 'Report §1.1',

              },

              {

                step: '03',

                title: 'Behavioral Profiler',

                desc: 'Calibrates polling intervals, function code distributions, and allowed register address boundaries.',

                source: 'Synopsis §5.1',

              },

              {

                step: '04',

                title: 'Tri-Engine Evaluation',

                desc: 'Three engines analyse every frame or flow across rule-based, unsupervised ML, and state FSM.',

                source: 'Report §3.2.3',

              },

              {

                step: '05',

                title: 'Explainable Alerting',

                desc: 'Ensemble voting, ISO severity assignment, and human-readable root-cause evidence synthesis.',

                source: 'Report §3.2.4',

              },

              {

                step: '06',

                title: 'Telemetry & Mitigation',

                desc: 'Zero-latency WebSocket event streaming to SOC console with simulated host isolation gateway.',

                source: 'Report §3.2.5',

              },

            ].map((p, i) => (

              <div key={i} className="p-6 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)]">

                <div className="flex items-center justify-between mb-4">

                  <span className="font-mono text-xs font-bold text-[var(--accent-primary)] px-2.5 py-1 rounded bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">

                    STEP {p.step}

                  </span>

                  <span className="font-mono text-[10px] text-[var(--text-muted)]">{p.source}</span>

                </div>

                <h3 className="text-base font-semibold mb-2">{p.title}</h3>

                <p className="text-xs text-[var(--text-secondary)] leading-relaxed">{p.desc}</p>

              </div>

            ))}

          </div>

        </section>



        {/* ================================================================== */}

        {/* 4. THREE ENGINES */}

        {/* ================================================================== */}

        <section id="engines" className="py-20 px-6 max-w-[1280px] mx-auto border-t border-[var(--border-subtle)]">

          <div className="text-center max-w-2xl mx-auto mb-16">

            <span className="font-mono text-xs text-[var(--accent-primary)] tracking-wider uppercase font-semibold">

              Hybrid Detection Core

            </span>

            <h2 className="text-[36px] sm:text-[52px] lg:text-[76px] font-bold mt-2 leading-[0.95] tracking-tight">

              Three Engines. Complementary Strengths.

            </h2>

            <p className="text-xs text-[var(--text-muted)] font-mono mt-2">

              Source: Prajwal_STC_Seminar_Report_Modbus.docx §3.2.3 ("Three engines analyse every frame or flow")

            </p>

          </div>



          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">

            {/* Rule Engine */}

            <div className="p-6 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-col justify-between">

              <div>

                <div className="font-mono text-xs font-bold text-[var(--accent-primary)] mb-2">ENGINE 1</div>

                <h3 className="text-lg font-bold mb-4">Rule-Based Engine</h3>

                <div className="mb-4">

                  <div className="font-mono text-[11px] font-semibold text-[var(--sev-low)] uppercase mb-1">✓ What It Catches:</div>

                  <p className="text-xs text-[var(--text-secondary)]">

                    Known Modbus protocol violations, illegal function codes, out-of-range address offsets, and unauthorized master IP addresses.

                  </p>

                </div>

                <div>

                  <div className="font-mono text-[11px] font-semibold text-[var(--sev-critical)] uppercase mb-1">✗ Blind Spot:</div>

                  <p className="text-xs text-[var(--text-secondary)]">

                    Novel zero-day attack variants and subtle parameter tampering occurring within permitted register address ranges.

                  </p>

                </div>

              </div>

            </div>



            {/* ML Engine */}

            <div className="p-6 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-col justify-between">

              <div>

                <div className="font-mono text-xs font-bold text-[var(--accent-primary)] mb-2">ENGINE 2</div>

                <h3 className="text-lg font-bold mb-4">Unsupervised ML Engine</h3>

                <div className="mb-4">

                  <div className="font-mono text-[11px] font-semibold text-[var(--sev-low)] uppercase mb-1">✓ What It Catches:</div>

                  <p className="text-xs text-[var(--text-secondary)]">

                    High-dimensional statistical anomalies, abnormal request frequency bursts, and statistical polling cadence drifts.

                  </p>

                </div>

                <div>

                  <div className="font-mono text-[11px] font-semibold text-[var(--sev-critical)] uppercase mb-1">✗ Blind Spot:</div>

                  <p className="text-xs text-[var(--text-secondary)]">

                    Low-frequency stealth attacks indistinguishable from background operational noise without semantic protocol state context.

                  </p>

                </div>

              </div>

            </div>



            {/* FSM Engine */}

            <div className="p-6 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] flex flex-col justify-between">

              <div>

                <div className="font-mono text-xs font-bold text-[var(--accent-primary)] mb-2">ENGINE 3</div>

                <h3 className="text-lg font-bold mb-4">State Transition FSM</h3>

                <div className="mb-4">

                  <div className="font-mono text-[11px] font-semibold text-[var(--sev-low)] uppercase mb-1">✓ What It Catches:</div>

                  <p className="text-xs text-[var(--text-secondary)]">

                    Protocol sequence violations, unsolicited server responses, transaction ID desynchronization, and replay attacks.

                  </p>

                </div>

                <div>

                  <div className="font-mono text-[11px] font-semibold text-[var(--sev-critical)] uppercase mb-1">✗ Blind Spot:</div>

                  <p className="text-xs text-[var(--text-secondary)]">

                    Statistically abnormal payloads that strictly conform to valid Modbus request/response state machine ordering.

                  </p>

                </div>

              </div>

            </div>

          </div>

        </section>



        {/* ================================================================== */}

        {/* 5. EXPLAINABLE ALERT SCHEMA */}

        {/* ================================================================== */}

        <section id="example" className="py-20 px-6 max-w-[1280px] mx-auto border-t border-[var(--border-subtle)]">

          <div className="text-center max-w-2xl mx-auto mb-16">

            <span className="font-mono text-xs text-[var(--accent-primary)] tracking-wider uppercase font-semibold">

              Forensic Schema

            </span>

            <h2 className="text-[36px] sm:text-[52px] lg:text-[76px] font-bold mt-2 leading-[0.95] tracking-tight">

              Explainable Alert Structure

            </h2>

            <div className="inline-block mt-3 px-3 py-1 rounded bg-[rgba(251,191,36,0.1)] border border-[rgba(251,191,36,0.3)] font-mono text-[11px] text-[var(--sev-medium)]">

              Illustrative example, not a result

            </div>

          </div>



          <div className="max-w-2xl mx-auto rounded-xl bg-[var(--bg-surface)] border border-[var(--border-ui)] p-6 shadow-xl font-mono text-xs">

            <div className="flex items-center justify-between pb-4 border-b border-[var(--border-subtle)] mb-4">

              <div className="flex items-center gap-2">

                <span className="w-2.5 h-2.5 rounded-full bg-[var(--sev-critical)]" />

                <span className="font-bold text-[var(--sev-critical)]">CRITICAL [X]</span>

                <span className="text-[var(--text-muted)]">|</span>

                <span className="text-[var(--text-secondary)]">unauthorized_write_burst</span>

              </div>

              <span className="text-[var(--text-muted)] text-[11px]">ID: 9a7b4f2c-example</span>

            </div>



            <div className="space-y-3">

              <div>

                <span className="text-[var(--text-muted)]">Vector: </span>

                <span className="text-[var(--text-primary)]">192.168.1.105:45822 → 192.168.1.50:502 (Unit 1, FC 16)</span>

              </div>

              <div>

                <span className="text-[var(--text-muted)]">Confidence: </span>

                <span className="text-[var(--accent-primary)] font-bold">0.96</span>

                <span className="text-[var(--text-muted)]"> | Risk Score: </span>

                <span className="text-[var(--sev-critical)] font-bold">92.0 / 100</span>

              </div>

              <div>

                <span className="text-[var(--text-muted)]">Engines Triggered: </span>

                <span className="px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--text-primary)] mr-1">rule</span>

                <span className="px-1.5 py-0.5 rounded bg-[var(--bg-elevated)] text-[var(--text-primary)]">ml</span>

              </div>

              <div>

                <span className="text-[var(--text-muted)]">Explanation: </span>

                <span className="text-[var(--text-secondary)]">

                  Burst of 28 holding register write requests (FC 16) detected in 220ms from uncalibrated host. Exceeds historical baseline profile (max 4.2 req/s).

                </span>

              </div>

              <div>

                <span className="text-[var(--text-muted)]">Recommended Action: </span>

                <span className="text-[var(--sev-high)]">

                  Isolate transmitting host 192.168.1.105 at industrial gateway; verify PLC coil state 0x0020.

                </span>

              </div>

            </div>

          </div>

        </section>



        {/* ================================================================== */}

        {/* 6. SCOPE AND LIMITATIONS */}

        {/* ================================================================== */}

        <section id="scope" className="py-20 px-6 max-w-[1280px] mx-auto border-t border-[var(--border-subtle)]">

          <div className="text-center max-w-2xl mx-auto mb-16">

            <span className="font-mono text-xs text-[var(--accent-primary)] tracking-wider uppercase font-semibold">

              Research Boundaries

            </span>

            <h2 className="text-[36px] sm:text-[52px] lg:text-[76px] font-bold mt-2 leading-[0.95] tracking-tight">

              Scope & Explicit Limitations

            </h2>

            <p className="text-xs text-[var(--text-muted)] font-mono mt-2">

              Source: Prajwal_STC_Seminar_Report_Modbus.docx §1.4, Table 1.2 ("The scope of the work is limited to a prototype in a controlled environment")

            </p>

          </div>



          <div className="grid grid-cols-1 md:grid-cols-2 gap-8 max-w-4xl mx-auto">

            {/* In Scope */}

            <div className="p-6 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)]">

              <h3 className="font-display font-bold text-base text-[var(--sev-low)] mb-4 flex items-center gap-2">

                <span>[✓]</span> Within Scope (Table 1.2)

              </h3>

              <ul className="space-y-3 text-xs text-[var(--text-secondary)]">

                <li className="flex items-start gap-2">

                  <span className="text-[var(--sev-low)] font-bold">✓</span>

                  <span>Modbus TCP and simulated Modbus RTU analysis</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--sev-low)] font-bold">✓</span>

                  <span>Offline PCAP and live traffic monitoring</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--sev-low)] font-bold">✓</span>

                  <span>Modbus packet parsing and feature extraction</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--sev-low)] font-bold">✓</span>

                  <span>Device-specific behavioural profiling</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--sev-low)] font-bold">✓</span>

                  <span>Rule-based, ML-based and FSM-based detection</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--sev-low)] font-bold">✓</span>

                  <span>Real-time dashboard and explainable alerts</span>

                </li>

              </ul>

            </div>



            {/* Out of Scope */}

            <div className="p-6 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)]">

              <h3 className="font-display font-bold text-base text-[var(--text-muted)] mb-4 flex items-center gap-2">

                <span>[✗]</span> Out of Scope (Table 1.2)

              </h3>

              <ul className="space-y-3 text-xs text-[var(--text-secondary)]">

                <li className="flex items-start gap-2">

                  <span className="text-[var(--text-muted)] font-bold">✗</span>

                  <span>Production deployment on live industrial networks</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--text-muted)] font-bold">✗</span>

                  <span>Automatic blocking in critical infrastructure</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--text-muted)] font-bold">✗</span>

                  <span>Direct control of physical PLCs</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--text-muted)] font-bold">✗</span>

                  <span>Safety certification or safety guarantees</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--text-muted)] font-bold">✗</span>

                  <span>Protection of all industrial protocols (DNP3, IEC 61850, PROFINET, OPC UA)</span>

                </li>

                <li className="flex items-start gap-2">

                  <span className="text-[var(--text-muted)] font-bold">✗</span>

                  <span>Production-grade active defence</span>

                </li>

              </ul>

            </div>

          </div>

        </section>



        {/* ================================================================== */}

        {/* 7. FAQ ACCORDION */}

        {/* ================================================================== */}

        <section id="faq" className="py-20 px-6 max-w-[1280px] mx-auto border-t border-[var(--border-subtle)]">

          <div className="text-center max-w-2xl mx-auto mb-16">

            <span className="font-mono text-xs text-[var(--accent-primary)] tracking-wider uppercase font-semibold">

              Clarifications

            </span>

            <h2 className="text-[36px] sm:text-[52px] lg:text-[76px] font-bold mt-2 leading-[0.95] tracking-tight">

              Frequently Answered Questions

            </h2>

          </div>



          <div className="max-w-3xl mx-auto space-y-4">

            {[

              {

                q: 'What is the role of the MBAP header in Modbus TCP?',

                a: 'The Modbus Application Protocol (MBAP) header prefixes the Modbus PDU with a 7-byte wrapper containing the Transaction ID (2B), Protocol ID (2B, 0=Modbus), Length (2B), and Unit Identifier (1B). (Seminar Report §1.1)',

              },

              {

                q: 'Why does the hybrid engine combine Rule, ML, and FSM approaches?',

                a: 'Three engines analyse every frame or flow across rule-based detection, machine learning, and finite-state-machine analysis to maximize attack coverage. (Seminar Report §3.2.3)',

              },

              {

                q: 'How does the system distinguish benign polling jitter from attacks?',

                a: 'The Behavioral Profiler calculates empirical mean polling cadence and standard deviation across a calibration window, requiring multi-sample statistical deviation before flagging rate anomalies. (Synopsis §5.1)',

              },

              {

                q: 'What datasets are used for offline calibration and testing?',

                a: 'Evaluation is performed on the Canadian Institute for Cybersecurity (CIC) Modbus 2023 dataset and the Frazao et al. (2018) industrial testbed captures. (Report §4.1 & docs/DATASETS.md)',

              },

              {

                q: 'How are isolated hosts managed in the mitigation engine?',

                a: 'When an alert meets the critical threshold, the mitigation module simulates blocking the offending source IPv4 address at the virtual gateway, transitioning alert status from open to isolated. (Contracts §4)',

              },

            ].map((faq, i) => (

              <div

                key={i}

                className="rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] overflow-hidden"

              >

                <button

                  onClick={() => toggleFaq(i)}

                  className="w-full p-5 text-left font-display font-medium text-sm flex items-center justify-between hover:bg-[var(--bg-elevated)] transition-colors cursor-pointer"

                  aria-expanded={openFaq === i}

                >

                  <span>{faq.q}</span>

                  <span className="font-mono text-xs text-[var(--accent-primary)] font-bold">

                    {openFaq === i ? '−' : '+'}

                  </span>

                </button>

                {openFaq === i && (

                  <div className="p-5 pt-0 text-xs text-[var(--text-secondary)] leading-relaxed border-t border-[var(--border-subtle)] mt-2">

                    {faq.a}

                  </div>

                )}

              </div>

            ))}

          </div>

        </section>



        {/* ================================================================== */}

        {/* 8. FINAL CALL TO ACTION */}

        {/* ================================================================== */}

        <section className="py-24 px-6 max-w-[1280px] mx-auto text-center border-t border-[var(--border-subtle)]">

          <h2 className="text-3xl md:text-5xl font-bold mb-6">

            Inspect Real-Time Modbus Telemetry

          </h2>

          <p className="text-sm md:text-base text-[var(--text-secondary)] max-w-xl mx-auto mb-8">

            Connect directly to live packet capture stream or launch the testbed mock server for interactive incident inspection.

          </p>

          <Link

            to="/console"

            className="inline-block px-8 py-4 rounded-full bg-[var(--accent-primary)] text-[#0B0E14] font-display font-bold text-sm tracking-wide hover:brightness-110 active:scale-95 transition-all no-underline shadow-lg"

          >

            Open SOC Console →

          </Link>

        </section>

      </main>



      <Footer />

    </div>

  );

}

