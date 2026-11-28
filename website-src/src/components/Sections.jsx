import './Sections.css'

const REL = 'https://github.com/dipapus-gif/WINSHIELD-TECHCRUSH-ETHICAL-HACKING-CAPSTONE-PROJECT/releases/latest'
const REPO = 'https://github.com/dipapus-gif/WINSHIELD-TECHCRUSH-ETHICAL-HACKING-CAPSTONE-PROJECT'

const features = [
  ['Real-time monitoring', 'Watches the folders you choose and logs every create, modify, rename and delete in a sliding window.'],
  ['Detection engine', 'Rule-based detectors add up to a 0 to 100 score that maps to Medium, High or Critical. An optional classifier can raise a score, never lower one.'],
  ['Decoy files', 'Bait files nobody should touch. If anything modifies, renames or deletes one, WinShield raises a Critical alert at once.'],
  ['File integrity', 'SHA-256 baselines of your files, then a comparison of what was modified, deleted, renamed or added.'],
  ['Behaviour analysis', 'Flags heavy disk writes, programs started from temp folders, attempts to disable Defender and deletion of backups.'],
  ['Automated response', 'Suspends or stops malicious processes with guard rails, quarantines files, isolates the network and keeps evidence.'],
  ['Backup and recovery', 'Verified recovery points, tamper checks and restores where every file is checked against its recorded hash.'],
  ['Dashboard and reports', 'Live threat level, incident history with actions taken, and downloadable HTML or CSV reports.'],
]

const steps = [
  ['Watch', 'Protected folders are monitored continuously. Each change becomes an event with its extension and an entropy sample.'],
  ['Detect', 'Rules look at the last seconds of activity: mass changes, extension swaps, ransom-note names, near-random content and decoys.'],
  ['Respond', 'An incident opens with severity, evidence and recommendations. The app can suspend the process, quarantine it and isolate the network.'],
  ['Recover', 'Restore from a recovery point taken before the incident. Every restored file is hash-checked and damaged versions are kept.'],
]

const rules = [
  ['R-HONEYPOT', 'A decoy file is touched, renamed or deleted', 'Any touch'],
  ['R-MASS-MODIFY', 'Many files changed in the live window', '40 files / 10 s'],
  ['R-EXT-CHANGE', 'Many files renamed or extension changed', '15 renames / 10 s'],
  ['R-SUSPICIOUS-EXT', 'Known ransomware extensions appear', '3 files'],
  ['R-ENTROPY', 'Written files look encrypted', '7.5 bits/byte on 8 files'],
  ['R-RANSOM-NOTE', 'A ransom-note style file is created', 'Any match'],
  ['R-MASS-DELETE', 'Many files deleted in the window', '40 files / 10 s'],
]

const faqs = [
  ['Does it replace Microsoft Defender?', 'No. WinShield is a defence-in-depth tool. Keep Defender on and keep a tested backup on a separate drive or account. Detection is heuristic, so expect occasional false alarms.'],
  ['Does it send my data anywhere?', 'No. Accounts, settings, history and recovery points live on your computer under %LocalAppData%\\WinShield. Passwords are stored only as salted hashes.'],
  ['Why does the browser edition look different?', 'Browsers cannot see other programs or control the operating system, so the browser edition is a faithful simulation for demonstration. The Windows app does the real monitoring and response.'],
  ['How can I test it safely?', 'Use the sandbox ISO or the WinShield Lab tool inside a virtual machine, then run the included test script. It only touches dummy files in its own folder. Never run it on a working PC.'],
  ['Do I need administrator rights?', 'Monitoring, decoys, integrity checks, backups and alerts work without them. Suspending some processes, Controlled Folder Access and network isolation need elevation.'],
]

export default function Sections() {
  return (
    <>
      <section className="sec" id="features">
        <div className="sec__head" data-reveal><p className="eyebrow">Capabilities</p>
          <h2>Everything you need to spot, stop and recover</h2></div>
        <div className="cards">
          {features.map(([t, d], i) => (
            <article className="card" key={t} data-reveal>
              <span className="card__n">{String(i + 1).padStart(2, '0')}</span>
              <h3>{t}</h3><p>{d}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="sec" id="how">
        <div className="sec__head" data-reveal><p className="eyebrow">How it works</p>
          <h2>Four stages from first sign to verified recovery</h2></div>
        <ol className="steps" data-line data-reveal>
          {steps.map(([t, d], i) => (
            <li key={t} data-reveal><span className="steps__n">{i + 1}</span><h3>{t}</h3><p>{d}</p></li>
          ))}
        </ol>
      </section>

      <section className="sec" id="detection">
        <div className="sec__head" data-reveal><p className="eyebrow">Transparent detection</p>
          <h2>No black box. These are the rules.</h2>
          <p className="sec__lead">Default thresholds, all adjustable in Settings. A score of 35 or more is Medium, 60 High and 85 Critical.</p></div>
        <div className="tablewrap">
          <table className="rules">
            <thead><tr><th>Rule</th><th>Fires when</th><th>Default</th></tr></thead>
            <tbody>{rules.map(([a, b, c]) => <tr key={a} data-reveal><td><code>{a}</code></td><td>{b}</td><td>{c}</td></tr>)}</tbody>
          </table>
        </div>
      </section>

      <section className="sec" id="download">
        <div className="sec__head" data-reveal><p className="eyebrow">Get it</p>
          <h2>Two editions, one idea</h2></div>
        <div className="editions">
          <article className="ed ed--main" data-reveal>
            <h3>Windows app</h3>
            <p>A WPF desktop application on .NET 8 with a local SQLite database, light and dark themes, and on-device accounts with a recovery key.</p>
            <ul>
              <li>Small build (about 2 MB, needs the free .NET 8 Desktop Runtime)</li>
              <li>Standalone build (about 65 MB, nothing to install)</li>
              <li>Sandbox ISO for safe testing in a VM</li>
            </ul>
            <a className="btn btn--flame ed__btn" href={REL} rel="noopener">Download from GitHub</a>
          </article>
          <article className="ed" data-reveal>
            <h3>Browser edition</h3>
            <p>Runs the same detection rules in a simulated environment so you can see an attack detected in under a minute. Nothing leaves the page.</p>
            <a className="hero__sec" href="/app/">Open the live demo</a>
            <a className="hero__sec" href="/docs/">Read the docs</a>
          </article>
        </div>
      </section>

      <section className="sec" id="faq">
        <div className="sec__head" data-reveal><p className="eyebrow">Questions</p><h2>Straight answers, including the limits</h2></div>
        <div className="faq">
          {faqs.map(([q, a]) => (
            <details key={q} data-reveal><summary>{q}</summary><p>{a}</p></details>
          ))}
        </div>
      </section>

      <footer className="foot">
        <div className="foot__brand"><img src="/favicon.png" alt="" width="32" height="32" /><span>WinShield</span></div>
        <p>TechCrush Ethical Hacking capstone project. A learning and defence-in-depth tool, not a replacement for Microsoft Defender.</p>
        <nav aria-label="Footer"><a href="/docs/">Docs</a><a href="/app/">Live demo</a><a href={REPO} rel="noopener">Source</a></nav>
      </footer>
    </>
  )
}
