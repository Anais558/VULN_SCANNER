import { useState, useEffect } from "react"
import axios from "axios"
import { Shield, Search, AlertTriangle, CheckCircle, Download, ChevronDown, ChevronUp, Terminal, Wifi } from "lucide-react"

const API = import.meta.env.VITE_API_URL

const SEVERITY_CONFIG = {
  Critical: { color: "#f85149", bg: "#3d1a1a", border: "#6e2e2e" },
  High:     { color: "#d29922", bg: "#2d2408", border: "#5a4a10" },
  Medium:   { color: "#58a6ff", bg: "#0d2136", border: "#1a4a7a" },
  Low:      { color: "#3fb950", bg: "#0d2b14", border: "#1a5c2a" },
}

const Tag = ({ severity }) => {
  const c = SEVERITY_CONFIG[severity] || SEVERITY_CONFIG.Low
  return (
    <span style={{
      background: c.bg, color: c.color, border: `1px solid ${c.border}`,
      padding: "2px 10px", borderRadius: 4, fontSize: 11,
      fontFamily: "'JetBrains Mono', monospace", fontWeight: 700,
      textTransform: "uppercase", letterSpacing: "0.08em"
    }}>
      {severity}
    </span>
  )
}

const FindingCard = ({ finding }) => {
  const [open, setOpen] = useState(false)
  const c = SEVERITY_CONFIG[finding.severity] || SEVERITY_CONFIG.Low

  return (
    <div style={{
      border: `1px solid ${c.border}`, borderRadius: 8,
      marginBottom: 12, overflow: "hidden", background: "#161b22"
    }}>
      <div
        onClick={() => setOpen(!open)}
        style={{
          padding: "12px 18px", display: "flex", alignItems: "center",
          gap: 12, cursor: "pointer", background: c.bg,
          borderBottom: open ? `1px solid ${c.border}` : "none"
        }}
      >
        <Tag severity={finding.severity} />
        <span style={{ color: "#e6edf3", fontWeight: 600, flex: 1, fontSize: 14 }}>
          {finding.type}
          {finding.parameter && finding.parameter !== "N/A" && (
            <span style={{ color: "#8b949e", fontWeight: 400 }}> — {finding.parameter}</span>
          )}
          {finding.cve_id && (
            <span style={{ color: "#58a6ff", fontFamily: "monospace" }}> {finding.cve_id}</span>
          )}
        </span>
        {open ? <ChevronUp size={16} color="#8b949e" /> : <ChevronDown size={16} color="#8b949e" />}
      </div>

      {open && (
        <div style={{ padding: "16px 18px" }}>
          {finding.url && (
            <Row label="URL" value={finding.url} mono />
          )}
          {finding.parameter && finding.parameter !== "N/A" && (
            <Row label="Paramètre" value={finding.parameter} mono />
          )}
          {finding.payload && finding.payload !== "N/A" && (
            <div style={{ marginBottom: 10 }}>
              <div style={{ color: "#8b949e", fontSize: 11, marginBottom: 4, textTransform: "uppercase", letterSpacing: "0.06em" }}>Payload</div>
              <div style={{
                background: "#0d1117", color: "#a8ff78", padding: "8px 12px",
                borderRadius: 4, fontFamily: "'JetBrains Mono', monospace",
                fontSize: 12, wordBreak: "break-all", border: "1px solid #30363d"
              }}>
                {finding.payload}
              </div>
            </div>
          )}
          {finding.cvss_score && (
            <Row label="CVSS Score" value={`${finding.cvss_score} (v${finding.cvss_version})`} />
          )}
          <Row label="Preuve" value={finding.evidence} />
          <Row label="Description" value={finding.description} />
          <div style={{
            background: "#0d2b14", border: "1px solid #1a5c2a",
            borderRadius: 4, padding: "10px 14px", marginTop: 10
          }}>
            <span style={{ color: "#3fb950", fontSize: 12 }}>
              <strong>Remédiation :</strong> {finding.remediation}
            </span>
          </div>
          {finding.url && finding.cve_id && (
            <a href={finding.url} target="_blank" rel="noreferrer"
              style={{ color: "#58a6ff", fontSize: 12, display: "inline-block", marginTop: 8 }}>
              Voir sur NVD →
            </a>
          )}
        </div>
      )}
    </div>
  )
}

const Row = ({ label, value, mono }) => (
  <div style={{ display: "grid", gridTemplateColumns: "110px 1fr", gap: 8, marginBottom: 8, fontSize: 13 }}>
    <span style={{ color: "#8b949e", fontWeight: 500 }}>{label}</span>
    <span style={{
      color: "#e6edf3", wordBreak: "break-all",
      fontFamily: mono ? "'JetBrains Mono', monospace" : "inherit", fontSize: mono ? 12 : 13
    }}>{value}</span>
  </div>
)

const SeverityBar = ({ findings }) => {
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 }
  findings.forEach(f => { if (counts[f.severity] !== undefined) counts[f.severity]++ })
  const total = findings.length

  return (
    <div style={{ marginBottom: 28 }}>
      <div style={{ display: "flex", gap: 16, marginBottom: 12 }}>
        {Object.entries(counts).map(([sev, count]) => (
          <div key={sev} style={{
            flex: 1, background: SEVERITY_CONFIG[sev].bg,
            border: `1px solid ${SEVERITY_CONFIG[sev].border}`,
            borderRadius: 8, padding: "16px", textAlign: "center"
          }}>
            <div style={{ fontSize: 32, fontWeight: 700, color: SEVERITY_CONFIG[sev].color, fontFamily: "'JetBrains Mono', monospace" }}>{count}</div>
            <div style={{ fontSize: 11, color: "#8b949e", textTransform: "uppercase", letterSpacing: "0.06em", marginTop: 4 }}>{sev}</div>
          </div>
        ))}
      </div>
      {total > 0 && (
        <div style={{ display: "flex", height: 6, borderRadius: 3, overflow: "hidden", gap: 2 }}>
          {Object.entries(counts).map(([sev, count]) =>
            count > 0 ? (
              <div key={sev} style={{
                flex: count / total, background: SEVERITY_CONFIG[sev].color,
                transition: "flex 0.5s ease"
              }} />
            ) : null
          )}
        </div>
      )}
    </div>
  )
}

export default function App() {
  const [target, setTarget] = useState("")
  const [allowedTargets, setAllowedTargets] = useState([])
  const [loginUrl, setLoginUrl] = useState("")
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [useAuth, setUseAuth] = useState(false)
  const [modules, setModules] = useState(["xss", "sqli", "headers"])
  const [status, setStatus] = useState("idle") // idle | scanning | done | error
  const [logs, setLogs] = useState([])
  const [result, setResult] = useState(null)
  const [filter, setFilter] = useState("All")
  const [selectionMode, setSelectionMode] = useState("select") // select | manual

  // Charger la liste des cibles autorisées au montage
  useEffect(() => {
    axios.get(`${API}/allowed-targets`)
      .then(res => {
        const hosts = res.data.targets.filter(t => t !== "localhost" && t !== "127.0.0.1")
        setAllowedTargets(hosts)
        if (hosts.length > 0) setTarget(`http://${hosts[0]}`)
      })
      .catch(() => {
        // fallback si l'API n'est pas joignable au chargement
        setAllowedTargets(["testphp.vulnweb.com", "demo.testfire.net", "zero.webappsecurity.com"])
      })
  }, [])

  const addLog = (msg, type = "info") => {
    setLogs(prev => [...prev, { msg, type, ts: new Date().toLocaleTimeString() }])
  }

  const toggleModule = (m) => {
    setModules(prev => prev.includes(m) ? prev.filter(x => x !== m) : [...prev, m])
  }

  const normalizeTarget = (value) => {
    if (!value) return ""
    return value.match(/^https?:\/\//i) ? value : `http://${value}`
  }

  const startScan = async () => {
    if (!target) return
    const normalizedTarget = normalizeTarget(target)
    setStatus("scanning")
    setLogs([])
    setResult(null)

    addLog(`Initialisation du scan sur ${normalizedTarget}`, "info")
    if (useAuth) addLog(`Authentification activée — ${loginUrl}`, "info")
    addLog(`Modules actifs : ${modules.join(", ")}`, "info")

    const payload = {
      target: normalizedTarget,
      modules,
      auth: useAuth ? { login_url: loginUrl, username, password } : null,
      allow_manual: selectionMode === "manual"
    }

    try {
      addLog("Connexion à l'API VulnScanner...", "info")
      await new Promise(r => setTimeout(r, 500))
      addLog("Lancement du crawler...", "info")

      const res = await axios.post(`${API}/scan`, payload)
      const data = res.data

      if (data.status === "target_not_allowed") {
        addLog("Cette cible n'est pas autorisée — choisissez un site de test de la liste", "error")
        setStatus("error")
        return
      }

      if (data.status === "auth_failed") {
        addLog("Authentification échouée — vérifiez les credentials", "error")
        setStatus("error")
        return
      }

      addLog(`Crawler terminé — ${data.pages_found} pages, ${data.forms_found} formulaires`, "success")

      if (modules.includes("xss")) addLog("Scanner XSS en cours...", "info")
      if (modules.includes("sqli")) addLog("Scanner SQLi en cours...", "info")
      if (modules.includes("headers")) addLog("Analyse des headers HTTP...", "info")

      addLog(`CVE Lookup NVD — technologies : ${data.technologies.map(t => t.value).join(", ") || "aucune détectée"}`, "info")
      addLog(`Scan terminé — ${data.findings.length} vulnérabilités trouvées`, data.findings.length > 0 ? "warn" : "success")

      setResult(data)
      setStatus("done")
    } catch (err) {
      addLog(`Erreur : ${err.message}`, "error")
      setStatus("error")
    }
  }

  const downloadReport = async () => {
    addLog("Génération du rapport PDF...", "info")
    try {
      const res = await axios.post(`${API}/report`, {}, { responseType: "blob" })
      const url = window.URL.createObjectURL(new Blob([res.data]))
      const a = document.createElement("a")
      a.href = url
      a.download = `vulnscan_report_${Date.now()}.pdf`
      a.click()
      addLog("Rapport PDF téléchargé", "success")
    } catch {
      addLog("Erreur lors de la génération du rapport", "error")
    }
  }

  const filtered = result?.findings?.filter(f => filter === "All" || f.severity === filter) || []

  const inputStyle = {
    width: "100%", background: "#161b22", border: "1px solid #30363d",
    borderRadius: 6, padding: "10px 14px", color: "#e6edf3",
    fontSize: 13, fontFamily: "'JetBrains Mono', monospace", outline: "none",
    boxSizing: "border-box"
  }

  const selectStyle = {
    ...inputStyle,
    cursor: "pointer",
    appearance: "none",
    backgroundImage: "url(\"data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%238b949e' stroke-width='2'><polyline points='6 9 12 15 18 9'/></svg>\")",
    backgroundRepeat: "no-repeat",
    backgroundPosition: "right 14px center",
    backgroundSize: "16px",
    paddingRight: 40
  }

  const btnStyle = (active) => ({
    padding: "6px 14px", borderRadius: 4, fontSize: 12, cursor: "pointer",
    fontWeight: 600, border: active ? "1px solid #388bfd" : "1px solid #30363d",
    background: active ? "#1f3a5f" : "#161b22",
    color: active ? "#58a6ff" : "#8b949e",
    fontFamily: "'JetBrains Mono', monospace",
    textTransform: "uppercase", letterSpacing: "0.06em"
  })

  return (
    <div style={{ minHeight: "100vh", background: "#0d1117", color: "#e6edf3", fontFamily: "Inter, system-ui, sans-serif" }}>
      <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet" />

      {/* HEADER */}
      <div style={{ borderBottom: "1px solid #21262d", padding: "18px 40px", display: "flex", alignItems: "center", gap: 12 }}>
        <Shield size={22} color="#58a6ff" />
        <span style={{ fontSize: 18, fontWeight: 700, letterSpacing: "-0.02em" }}>VulnScanner</span>
        <span style={{
          marginLeft: 8, fontSize: 10, background: "#1f3a5f", color: "#58a6ff",
          border: "1px solid #388bfd", borderRadius: 4, padding: "2px 8px",
          fontFamily: "monospace", textTransform: "uppercase", letterSpacing: "0.08em"
        }}>v0.1.0</span>
        <span style={{ marginLeft: "auto", color: "#8b949e", fontSize: 12, display: "flex", alignItems: "center", gap: 6 }}>
          <Wifi size={14} color={status === "scanning" ? "#3fb950" : "#8b949e"} />
          {status === "scanning" ? "Scan en cours..." : status === "done" ? "Scan terminé" : "En attente"}
        </span>
      </div>

      <div style={{ maxWidth: 900, margin: "0 auto", padding: "40px 24px" }}>

        {/* FORMULAIRE */}
        <div style={{ background: "#161b22", border: "1px solid #30363d", borderRadius: 10, padding: 28, marginBottom: 28 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 20 }}>
            <Search size={16} color="#58a6ff" />
            <span style={{ fontWeight: 600, fontSize: 15 }}>Nouvelle cible</span>
          </div>

          <div style={{ marginBottom: 14 }}>
            <label style={{ display: "block", fontSize: 11, color: "#8b949e", marginBottom: 6, textTransform: "uppercase", letterSpacing: "0.06em" }}>
              Cible — sites de test autorisés uniquement
            </label>
            <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
              <button
                type="button"
                style={btnStyle(selectionMode === "select")}
                onClick={() => {
                  setSelectionMode("select")
                  if (!target && allowedTargets.length > 0) {
                    setTarget(`http://${allowedTargets[0]}`)
                  }
                }}
              >
                Sélection
              </button>
              <button
                type="button"
                style={btnStyle(selectionMode === "manual")}
                onClick={() => setSelectionMode("manual")}
              >
                Saisie manuelle
              </button>
            </div>

            {selectionMode === "select" ? (
              <select
                style={selectStyle}
                value={target}
                onChange={e => setTarget(e.target.value)}
              >
                {allowedTargets.length === 0 && <option value="">Chargement...</option>}
                {allowedTargets.map(host => (
                  <option key={host} value={`http://${host}`}>{host}</option>
                ))}
              </select>
            ) : (
              <input
                style={inputStyle}
                placeholder="https://example.com"
                value={target}
                onChange={e => setTarget(e.target.value)}
              />
            )}

            <div style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 8, fontSize: 11, color: "#8b949e" }}>
              <AlertTriangle size={12} color="#d29922" />
              Pour des raisons légales, seuls les sites volontairement vulnérables sont scannables.
            </div>
          </div>

          <div style={{ marginBottom: 14 }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, color: "#8b949e", cursor: "pointer", marginBottom: 10 }}>
              <input type="checkbox" checked={useAuth} onChange={e => setUseAuth(e.target.checked)} />
              Activer l'authentification
            </label>
            {useAuth && (
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 10 }}>
                <input style={inputStyle} placeholder="URL de login" value={loginUrl} onChange={e => setLoginUrl(e.target.value)} />
                <input style={inputStyle} placeholder="Username" value={username} onChange={e => setUsername(e.target.value)} />
                <input style={{ ...inputStyle }} type="password" placeholder="Password" value={password} onChange={e => setPassword(e.target.value)} />
              </div>
            )}
          </div>

          <div style={{ marginBottom: 20 }}>
            <label style={{ display: "block", fontSize: 11, color: "#8b949e", marginBottom: 8, textTransform: "uppercase", letterSpacing: "0.06em" }}>Modules</label>
            <div style={{ display: "flex", gap: 8 }}>
              {["xss", "sqli", "headers"].map(m => (
                <button key={m} style={btnStyle(modules.includes(m))} onClick={() => toggleModule(m)}>{m}</button>
              ))}
            </div>
          </div>

          <button
            onClick={startScan}
            disabled={status === "scanning" || !target}
            style={{
              background: status === "scanning" ? "#1f3a5f" : "#1f6feb",
              color: "white", border: "none", borderRadius: 6,
              padding: "10px 24px", fontSize: 14, fontWeight: 600,
              cursor: status === "scanning" || !target ? "not-allowed" : "pointer",
              opacity: !target ? 0.5 : 1,
              display: "flex", alignItems: "center", gap: 8
            }}
          >
            {status === "scanning" ? (
              <>
                <div style={{ width: 14, height: 14, border: "2px solid #58a6ff", borderTopColor: "transparent", borderRadius: "50%", animation: "spin 0.8s linear infinite" }} />
                Scan en cours...
              </>
            ) : (
              <><Search size={15} /> Lancer le scan</>
            )}
          </button>
        </div>

        {/* LOGS TERMINAL */}
        {logs.length > 0 && (
          <div style={{
            background: "#0d1117", border: "1px solid #30363d", borderRadius: 10,
            padding: 0, marginBottom: 28, overflow: "hidden"
          }}>
            <div style={{ background: "#161b22", padding: "10px 18px", borderBottom: "1px solid #30363d", display: "flex", alignItems: "center", gap: 8 }}>
              <Terminal size={14} color="#8b949e" />
              <span style={{ fontSize: 12, color: "#8b949e", fontFamily: "monospace" }}>scanner.log</span>
            </div>
            <div style={{ padding: "14px 18px", maxHeight: 200, overflowY: "auto" }}>
              {logs.map((log, i) => (
                <div key={i} style={{ display: "flex", gap: 12, marginBottom: 4, fontSize: 12, fontFamily: "'JetBrains Mono', monospace" }}>
                  <span style={{ color: "#484f58" }}>{log.ts}</span>
                  <span style={{ color: log.type === "error" ? "#f85149" : log.type === "success" ? "#3fb950" : log.type === "warn" ? "#d29922" : "#8b949e" }}>
                    [{log.type.toUpperCase()}]
                  </span>
                  <span style={{ color: "#e6edf3" }}>{log.msg}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* RÉSULTATS */}
        {result && (
          <div>
            <SeverityBar findings={result.findings} />

            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16 }}>
              <div style={{ display: "flex", gap: 8 }}>
                {["All", "Critical", "High", "Medium", "Low"].map(f => (
                  <button key={f} style={btnStyle(filter === f)} onClick={() => setFilter(f)}>{f}</button>
                ))}
              </div>
              <button
                onClick={downloadReport}
                style={{
                  background: "#1f6feb", color: "white", border: "none",
                  borderRadius: 6, padding: "8px 16px", fontSize: 12,
                  fontWeight: 600, cursor: "pointer", display: "flex", alignItems: "center", gap: 6
                }}
              >
                <Download size={14} /> Rapport PDF
              </button>
            </div>

            {filtered.length === 0 ? (
              <div style={{ textAlign: "center", padding: 40, color: "#8b949e" }}>
                <CheckCircle size={32} color="#3fb950" style={{ marginBottom: 12 }} />
                <div>Aucun finding pour ce filtre</div>
              </div>
            ) : (
              filtered.map((f, i) => <FindingCard key={i} finding={f} />)
            )}
          </div>
        )}
      </div>

      <style>{`
        @keyframes spin { to { transform: rotate(360deg); } }
        * { box-sizing: border-box; }
        input::placeholder { color: #484f58; }
        select option { background: #161b22; color: #e6edf3; }
        ::-webkit-scrollbar { width: 6px; }
        ::-webkit-scrollbar-track { background: #0d1117; }
        ::-webkit-scrollbar-thumb { background: #30363d; border-radius: 3px; }
      `}</style>
    </div>
  )
} 