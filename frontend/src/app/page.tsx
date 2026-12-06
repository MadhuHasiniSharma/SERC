'use client';

import React, { useState, useEffect, useRef } from 'react';
import {
  Shield,
  AlertTriangle,
  Terminal,
  Activity,
  Cpu,
  Lock,
  Flame,
  CheckCircle2,
  ChevronRight,
  Send,
  RefreshCw,
  Server,
  Zap,
  FileCode
} from 'lucide-react';

interface MitreTechnique {
  technique_id: string;
  technique_name: string;
  tactic: string;
  explanation?: string;
  description?: string;
}

interface ComplianceMapping {
  pci_dss?: string | null;
  hipaa?: string | null;
  gdpr?: string | null;
  nist_800_53?: string | null;
}

interface SecurityEvent {
  id: string;
  timestamp: string;
  level: number;
  rule_id: string;
  description: string;
  agent_name: string;
  agent_id: string;
  technique_id: string;
  mitre: MitreTechnique;
  compliance: ComplianceMapping;
  isolated: boolean;
  raw_log?: any;
}

interface AnalysisData {
  status?: string;
  analysis?: string;
  recommendations?: string;
  mitre_analysis?: MitreTechnique[];
  containment_steps?: string[];
  eradication_steps?: string[];
  recovery_steps?: string[];
  compliance?: ComplianceMapping;
  rag_sources?: {
    mitre?: string[];
    nist?: string[];
    ir_playbooks?: string[];
  };
}

interface ChatMessage {
  sender: 'user' | 'copilot';
  text: string;
  timestamp: string;
}

const SCENARIOS = [
  { id: 'T1078', label: '[Account Compromise] T1078 - Valid Accounts Abuse' },
  { id: 'T1586', label: '[Cloud Access] T1586 - Compromised Cloud Account' },
  { id: 'T1486', label: '[Ransomware] T1486 - Data Encrypted for Impact' },
  { id: 'T1485', label: '[Destruction] T1485 - Data Destruction' },
  { id: 'T1204.002', label: '[Execution] T1204.002 - Malicious File Execution' },
  { id: 'T1059.001', label: '[Scripting] T1059.001 - PowerShell Script Execution' },
  { id: 'T1566.001', label: '[Phishing] T1566.001 - Spearphishing Attachment' },
  { id: 'T1566.002', label: '[Phishing] T1566.002 - Spearphishing Link' },
  { id: 'T1082', label: '[Discovery] T1082 - System Information Discovery' },
  { id: 'T1016', label: '[Discovery] T1016 - System Network Configuration Discovery' },
  { id: 'T1003', label: '[Credential] T1003 - OS Credential Dumping' },
  { id: 'T1070.001', label: '[Defense Evasion] T1070.001 - Clear Windows Event Logs' },
];

const API_BASE_URL = ((process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000').replace(/\/+$/, '')).replace(/\/+$/, '');

export default function Dashboard() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisData | null>(null);
  const [loadingAnalysis, setLoadingAnalysis] = useState<boolean>(false);
  const [isolatingHost, setIsolatingHost] = useState<boolean>(false);

  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [chatInput, setChatInput] = useState<string>('');
  const [chatLoading, setChatLoading] = useState<boolean>(false);
  const chatScrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    fetchEvents();
  }, []);

  useEffect(() => {
    if (chatScrollRef.current) {
      chatScrollRef.current.scrollTop = chatScrollRef.current.scrollHeight;
    }
  }, [chatMessages, chatLoading]);

  const fetchEvents = async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/v1/events`);
      if (res.ok) {
        const data = await res.json();
        const incoming = data.events || [];
        setEvents(incoming);
        if (incoming.length > 0 && !selectedEvent) {
          triggerAnalysis(incoming[0]);
        }
      }
    } catch (err) {
      console.error('Failed to load events from backend:', err);
    }
  };

  const triggerAnalysis = async (alert: SecurityEvent) => {
    setSelectedEvent(alert);
    setLoadingAnalysis(true);
    setAnalysis(null);

    try {
      const res = await fetch(`${API_BASE_URL}/api/v1/events/${alert.id}/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          technique_id: alert.technique_id,
          description: alert.description
        }),
      });

      if (!res.ok) {
        const fallbackRes = await fetch(`${API_BASE_URL}/api/v1/analyze`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            incident_id: alert.id,
            technique_id: alert.technique_id,
            description: alert.description
          }),
        });
        if (!fallbackRes.ok) throw new Error(`Analysis failed with status ${fallbackRes.status}`);
        const data = await fallbackRes.json();
        setAnalysis(data);
      } else {
        const data = await res.json();
        setAnalysis(data);
      }

      setChatMessages([
        {
          sender: 'copilot',
          text: `Initialized incident analysis for ${alert.technique_id} on ${alert.agent_name}. Tri-collection RAG retrieved contextual MITRE, NIST, and response playbooks. How can I assist you?`,
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        },
      ]);
    } catch (err) {
      console.error('Analysis trigger failed:', err);
    } finally {
      setLoadingAnalysis(false);
    }
  };

  const handleEmulateScenario = async (techniqueId: string) => {
    if (!techniqueId) return;
    try {
      const res = await fetch(`${API_BASE_URL}/api/v1/emulate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ technique_id: techniqueId }),
      });
      if (res.ok) {
        const data = await res.json();
        if (data.event) {
          setEvents((prev) => [data.event, ...prev]);
          triggerAnalysis(data.event);
        }
      }
    } catch (err) {
      console.error('Emulation dispatch error:', err);
    }
  };

  const handleIsolateHost = async () => {
    if (!selectedEvent) return;
    setIsolatingHost(true);
    try {
      const res = await fetch(`${API_BASE_URL}/api/v1/active-response`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          incident_id: selectedEvent.id,
          action: 'isolate',
          target_host: selectedEvent.agent_name,
        }),
      });
      if (res.ok) {
        setSelectedEvent((prev) => (prev ? { ...prev, isolated: true } : null));
        setEvents((prev) =>
          prev.map((e) => (e.id === selectedEvent.id ? { ...e, isolated: true } : e))
        );
        setChatMessages((prev) => [
          ...prev,
          {
            sender: 'copilot',
            text: `[ACTIVE RESPONSE EXECUTED] Host ${selectedEvent.agent_name} successfully isolated. Applied drop rule: wazuh-firewall-drop-${selectedEvent.agent_name}.`,
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          },
        ]);
      }
    } catch (err) {
      console.error('Active response dispatch failed:', err);
    } finally {
      setIsolatingHost(false);
    }
  };

  const handleSendChat = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!chatInput.trim() || chatLoading) return;

    const userPrompt = chatInput.trim();
    setChatInput('');
    const currentTime = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

    setChatMessages((prev) => [
      ...prev,
      {
        sender: 'user',
        text: userPrompt,
        timestamp: currentTime,
      },
    ]);
    setChatLoading(true);

    try {
      const res = await fetch(`${API_BASE_URL}/api/v1/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: userPrompt,
          incident_id: selectedEvent?.id,
          technique_id: selectedEvent?.technique_id || 'T1204.002',
        }),
      });

      if (res.ok) {
        const data = await res.json();
        const responseText = data.reply || data.response || data.message || data.analysis || 'No output generated by model.';
        setChatMessages((prev) => [
          ...prev,
          {
            sender: 'copilot',
            text: responseText,
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          },
        ]);
      } else {
        setChatMessages((prev) => [
          ...prev,
          {
            sender: 'copilot',
            text: `Backend returned error code ${res.status}. Check terminal logs.`,
            timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          },
        ]);
      }
    } catch (err) {
      setChatMessages((prev) => [
        ...prev,
        {
          sender: 'copilot',
          text: `Connection error: Ensure backend and Ollama are active. (${String(err)})`,
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        },
      ]);
    } finally {
      setChatLoading(false);
    }
  };

  const mitreList = analysis?.mitre_analysis || (selectedEvent ? [selectedEvent.mitre] : []);
  const containmentSteps = analysis?.containment_steps || [
    'Isolate the endpoint from the internal subnet segment.',
    'Revoke active session tokens and force credential expiration.',
    'Deploy host firewall rules to restrict lateral communication.'
  ];
  const eradicationSteps = analysis?.eradication_steps || [
    'Terminate spawned execution trees and anomalous child processes.',
    'Remove staging payloads and unverified scripts from temporary directories.',
    'Inspect registry run keys and task schedulers for persistent autoruns.'
  ];
  const recoverySteps = analysis?.recovery_steps || [
    'Restore system configurations and modified binaries from validated golden images.',
    'Verify host agent heartbeat and ensure centralized audit log delivery.',
    'Conduct heightened monitoring across authentication logs for 48 hours.'
  ];

  return (
    <div className="flex flex-col h-screen bg-[#070b14] text-slate-100 font-sans overflow-hidden">
      {/* Top Header */}
      <header className="h-14 border-b border-slate-800 bg-[#0d1424] px-4 flex items-center justify-between shrink-0">
        <div className="flex items-center gap-3">
          <Shield className="w-6 h-6 text-emerald-400" />
          <div>
            <h1 className="font-bold text-sm tracking-wide text-white">SERC</h1>
            <p className="text-[10px] text-slate-400 -mt-0.5">Security Event Response Copilot (MDPI Sensors 2025)</p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 bg-slate-900 border border-slate-700/60 rounded-md px-2.5 py-1">
            <Flame className="w-3.5 h-3.5 text-rose-400" />
            <span className="text-xs text-rose-300 font-medium">Adversary Emulation:</span>
            <select
              className="bg-transparent text-xs text-slate-200 focus:outline-none cursor-pointer"
              defaultValue=""
              onChange={(e) => {
                handleEmulateScenario(e.target.value);
                e.target.value = '';
              }}
            >
              <option value="" disabled className="bg-slate-900 text-slate-400">Select from 12 Paper Scenarios...</option>
              {SCENARIOS.map((s) => (
                <option key={s.id} value={s.id} className="bg-slate-900 text-slate-200">
                  {s.label}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-2 text-xs bg-emerald-950/40 text-emerald-400 border border-emerald-800/40 px-2.5 py-1 rounded">
            <Activity className="w-3.5 h-3.5 animate-pulse" />
            <span>Wazuh: Active</span>
          </div>

          <div className="flex items-center gap-2 text-xs bg-cyan-950/40 text-cyan-400 border border-cyan-800/40 px-2.5 py-1 rounded">
            <Cpu className="w-3.5 h-3.5" />
            <span>Qdrant: 3 Collections (735+ Chunks)</span>
          </div>
        </div>
      </header>

      {/* Main 3-Column Layout */}
      <main className="flex-1 grid grid-cols-12 gap-0 overflow-hidden">
        
        {/* Column 1: Incoming Telemetry + Selected Alert Raw JSON Viewer */}
        <section className="col-span-3 border-r border-slate-800/80 bg-[#0a0f1d] flex flex-col overflow-hidden">
          <div className="p-3 border-b border-slate-800/80 flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-bold text-amber-400 tracking-wider">
              <AlertTriangle className="w-3.5 h-3.5" />
              <span>INCOMING TELEMETRY</span>
            </div>
            <button
              onClick={fetchEvents}
              className="text-slate-400 hover:text-slate-200 transition-colors p-1"
              title="Refresh alerts"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Top of Column 1: Active Selected Alert Card */}
          {selectedEvent ? (
            <div className="p-3 bg-slate-800/90 border-l-2 border-emerald-400 border-b border-slate-800/80">
              <div className="flex items-center justify-between mb-1">
                <span className="font-mono text-[10px] text-slate-400">
                  {selectedEvent.timestamp || 'Just now'}
                </span>
                <span
                  className={`text-[10px] font-bold px-1.5 py-0.5 rounded font-mono ${
                    selectedEvent.level >= 12
                      ? 'bg-rose-950 text-rose-300 border border-rose-800/60'
                      : selectedEvent.level >= 8
                      ? 'bg-amber-950 text-amber-300 border border-amber-800/60'
                      : 'bg-blue-950 text-blue-300 border border-blue-800/60'
                  }`}
                >
                  LVL {selectedEvent.level}
                </span>
              </div>
              <p className="text-xs font-semibold text-slate-100 truncate mb-1">
                {selectedEvent.mitre?.technique_name || selectedEvent.description}
              </p>
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span className="font-mono text-cyan-400">{selectedEvent.technique_id}</span>
                <span className="font-mono">{selectedEvent.agent_name}</span>
              </div>
            </div>
          ) : (
            <div className="p-3 text-xs text-slate-500 border-b border-slate-800/80">
              No alert currently selected.
            </div>
          )}

          {/* Bottom of Column 1 (Marked Area): Formatted Raw JSON of the selected alert */}
          <div className="flex-1 flex flex-col overflow-hidden bg-[#070b14]">
            <div className="px-3 py-2 border-b border-slate-800/80 bg-[#0a0f1d] flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-[11px] font-bold text-cyan-400 font-mono tracking-wider">
                <FileCode className="w-3.5 h-3.5 text-cyan-400" />
                <span>RAW TELEMETRY JSON</span>
              </div>
              <span className="text-[10px] font-mono text-slate-500">
                {selectedEvent ? `Rule ${selectedEvent.rule_id}` : 'Awaiting Selection'}
              </span>
            </div>

            <div className="flex-1 p-3 overflow-auto font-mono text-[10.5px] leading-relaxed text-emerald-300 bg-[#060912]">
              {selectedEvent ? (
                <pre className="whitespace-pre-wrap break-all">
                  {JSON.stringify(
                    selectedEvent.raw_log || {
                      id: selectedEvent.id,
                      timestamp: selectedEvent.timestamp,
                      rule: {
                        id: selectedEvent.rule_id,
                        level: selectedEvent.level,
                        description: selectedEvent.description,
                        mitre: {
                          id: [selectedEvent.technique_id],
                          technique: selectedEvent.mitre?.technique_name,
                          tactic: [selectedEvent.mitre?.tactic]
                        }
                      },
                      agent: {
                        id: selectedEvent.agent_id,
                        name: selectedEvent.agent_name,
                        ip: "192.168.1.105"
                      },
                      compliance: selectedEvent.compliance,
                      data: {
                        srcip: "10.0.0.45",
                        process: "powershell.exe",
                        status: selectedEvent.isolated ? "ISOLATED" : "ACTIVE"
                      }
                    },
                    null,
                    2
                  )}
                </pre>
              ) : (
                <div className="text-slate-500 text-center mt-6">
                  Select an alert to view its raw Wazuh telemetry JSON payload.
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Column 2: Incident Deep Dive & Table 4 Compliance */}
        <section className="col-span-5 border-r border-slate-800/80 bg-[#090e1a] flex flex-col overflow-y-auto p-4 space-y-4">
          {loadingAnalysis ? (
            <div className="h-full flex flex-col items-center justify-center text-slate-400 space-y-3">
              <RefreshCw className="w-6 h-6 animate-spin text-emerald-400" />
              <p className="text-xs">Tri-collection vector search & incident analysis in progress...</p>
            </div>
          ) : !selectedEvent ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-500">
              Select an alert from incoming telemetry to trigger copilot analysis.
            </div>
          ) : (
            <>
              <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-cyan-400" />
                    <span className="font-bold text-sm text-white">{selectedEvent.agent_name}</span>
                    <span className="text-xs text-slate-400 font-mono">({selectedEvent.agent_id})</span>
                  </div>
                  <span className="text-xs font-mono text-slate-400">Rule ID: {selectedEvent.rule_id}</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{selectedEvent.description}</p>
              </div>

              <div className="space-y-2">
                <h3 className="text-xs font-bold text-cyan-400 tracking-wider flex items-center gap-1.5">
                  <Zap className="w-3.5 h-3.5" />
                  <span>CORRELATED MITRE ATT&CK TACTICS & TECHNIQUES</span>
                </h3>
                <div className="space-y-2">
                  {mitreList.map((m, idx) => (
                    <div key={idx} className="bg-slate-900/60 border border-slate-800 rounded-md p-2.5 text-xs">
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-mono font-bold text-cyan-300">
                          {m.technique_id} - {m.technique_name}
                        </span>
                        <span className="text-[10px] bg-slate-800 text-slate-300 px-1.5 py-0.5 rounded font-mono">
                          {m.tactic}
                        </span>
                      </div>
                      <p className="text-slate-400 text-[11px] leading-relaxed">{m.description || m.explanation}</p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="space-y-3">
                <h3 className="text-xs font-bold text-emerald-400 tracking-wider flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>NIST SP 800-61 INCIDENT RESPONSE WORKFLOW</span>
                </h3>

                <div className="bg-slate-900/60 border border-slate-800 rounded-md p-3 space-y-3 text-xs">
                  <div>
                    <span className="font-bold text-amber-400 uppercase text-[10px] tracking-wider">1. Containment Phase</span>
                    <ul className="mt-1 space-y-1 text-slate-300">
                      {containmentSteps.map((step, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <ChevronRight className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                          <span>{step}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <span className="font-bold text-rose-400 uppercase text-[10px] tracking-wider">2. Eradication Phase</span>
                    <ul className="mt-1 space-y-1 text-slate-300">
                      {eradicationSteps.map((step, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <ChevronRight className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" />
                          <span>{step}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <span className="font-bold text-cyan-400 uppercase text-[10px] tracking-wider">3. Recovery Phase</span>
                    <ul className="mt-1 space-y-1 text-slate-300">
                      {recoverySteps.map((step, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <ChevronRight className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                          <span>{step}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <h3 className="text-xs font-bold text-violet-400 tracking-wider flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5" />
                  <span>REGULATORY COMPLIANCE MAPPING (PAPER TABLE 4)</span>
                </h3>
                <div className="grid grid-cols-2 gap-2 text-[11px]">
                  <div className="bg-slate-900/60 border border-slate-800 p-2.5 rounded">
                    <span className="font-bold text-blue-400 block mb-1">PCI DSS</span>
                    <p className="text-slate-300">{selectedEvent.compliance.pci_dss || 'No direct cardholder impact detected.'}</p>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-800 p-2.5 rounded">
                    <span className="font-bold text-emerald-400 block mb-1">HIPAA Security Rule</span>
                    <p className="text-slate-300">{selectedEvent.compliance.hipaa || 'No direct ePHI impact detected.'}</p>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-800 p-2.5 rounded">
                    <span className="font-bold text-amber-400 block mb-1">GDPR (EU 2016/679)</span>
                    <p className="text-slate-300">{selectedEvent.compliance.gdpr || 'No high-risk personal data breach flag.'}</p>
                  </div>
                  <div className="bg-slate-900/60 border border-slate-800 p-2.5 rounded">
                    <span className="font-bold text-purple-400 block mb-1">NIST SP 800-53 Rev. 5</span>
                    <p className="text-slate-300">{selectedEvent.compliance.nist_800_53 || 'Baseline control compliance maintained.'}</p>
                  </div>
                </div>
              </div>

              <div className="bg-rose-950/20 border border-rose-900/50 rounded-lg p-3 flex items-center justify-between">
                <div>
                  <h4 className="text-xs font-bold text-rose-300">Active Response Execution</h4>
                  <p className="text-[11px] text-slate-400">Trigger SOAR firewall drop rule on target host.</p>
                </div>
                <button
                  onClick={handleIsolateHost}
                  disabled={isolatingHost || selectedEvent.isolated}
                  className={`px-3 py-1.5 rounded text-xs font-semibold flex items-center gap-1.5 transition-all ${
                    selectedEvent.isolated
                      ? 'bg-slate-800 text-slate-500 cursor-not-allowed'
                      : 'bg-rose-600 hover:bg-rose-500 text-white shadow-lg shadow-rose-950'
                  }`}
                >
                  <Lock className="w-3.5 h-3.5" />
                  <span>{selectedEvent.isolated ? 'Host Isolated' : isolatingHost ? 'Isolating...' : 'Isolate Host'}</span>
                </button>
              </div>
            </>
          )}
        </section>

        {/* Column 3: Autonomous Copilot Chat */}
        <section className="col-span-4 bg-[#0a0f1d] flex flex-col overflow-hidden">
          <div className="p-3 border-b border-slate-800/80 flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <h2 className="text-xs font-bold text-white tracking-wider">AUTONOMOUS COPILOT</h2>
          </div>

          <div ref={chatScrollRef} className="flex-1 overflow-y-auto p-3 space-y-3">
            {chatMessages.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center p-6 text-xs text-slate-500 space-y-2">
                <Terminal className="w-8 h-8 text-slate-600" />
                <p>Copilot ready. Ask questions regarding containment, artifact hunting, or active responses.</p>
              </div>
            ) : (
              chatMessages.map((msg, idx) => (
                <div
                  key={idx}
                  className={`flex flex-col ${
                    msg.sender === 'user' ? 'items-end' : 'items-start'
                  }`}
                >
                  <div className="flex items-center gap-1.5 mb-1 text-[10px] text-slate-500">
                    <span>{msg.sender === 'user' ? 'SecAnalyst' : 'SERC Copilot'}</span>
                    <span>•</span>
                    <span>{msg.timestamp}</span>
                  </div>
                  <div
                    className={`max-w-[90%] rounded-lg p-2.5 text-xs leading-relaxed whitespace-pre-wrap ${
                      msg.sender === 'user'
                        ? 'bg-emerald-600/90 text-white'
                        : 'bg-slate-800/90 text-slate-200 border border-slate-700/60 font-mono text-[11px]'
                    }`}
                  >
                    {msg.text}
                  </div>
                </div>
              ))
            )}
            {chatLoading && (
              <div className="flex items-center gap-2 text-xs text-slate-400 p-2 bg-slate-900/60 border border-slate-800 rounded">
                <RefreshCw className="w-3.5 h-3.5 animate-spin text-emerald-400" />
                <span>SERC reasoning over tri-collection vector context...</span>
              </div>
            )}
          </div>

          <form onSubmit={handleSendChat} className="p-3 border-t border-slate-800/80 bg-[#0d1424] flex items-center gap-2">
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask Copilot (e.g., How to isolate host?)..."
              className="flex-1 bg-slate-950 border border-slate-800 rounded px-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500/60"
            />
            <button
              type="submit"
              disabled={chatLoading || !chatInput.trim()}
              className="bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-600 text-white p-2 rounded transition-colors"
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </section>
      </main>
    </div>
  );
}