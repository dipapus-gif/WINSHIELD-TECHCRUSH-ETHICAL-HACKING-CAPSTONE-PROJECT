import { ArrowRight, Globe, partners } from './icons.jsx'
import Backdrop from './Backdrop.jsx'
import './Hero.css'

const stats = [
  { value: '9', label: 'Detection rules' },
  { value: '87', label: 'Automated checks passing' },
  { value: '0', label: 'Bytes sent off your PC' },
]

const feed = [
  { sev: 'crit', tag: 'Critical', what: 'Decoy file touched', who: 'R-HONEYPOT' },
  { sev: 'high', tag: 'High', what: '40 files changed in 10 s', who: 'R-MASS-MODIFY' },
  { sev: 'med', tag: 'Medium', what: 'Files renamed to .locked', who: 'R-SUSPICIOUS-EXT' },
]

export default function Hero() {
  return (
    <section className="hero">
      <div className="hero__media">
        <div className="hero__glow" aria-hidden="true" />
        <Backdrop />
        <div className="hero__badge" aria-hidden="true">
          <i className="hero__ring hero__ring--2" />
          <i className="hero__ring" />
          <img src="/badge.png" alt="" width="640" height="640" />
        </div>
        <div className="hero__scrim" aria-hidden="true" />
        <div className="hero__rules" aria-hidden="true">
          <span /><span /><span />
        </div>
      </div>

      <div className="hero__inner">
        <div className="hero__lead">
          <p className="hero__note">
            <Globe className="hero__note-icon" />
            <span>Built for Windows 10 and 11.<br />Everything stays on your device.</span>
          </p>

          <h1 className="hero__title">
            Catch ransomware<br />
            while it is<br />
            still <em>happening</em>
          </h1>

          <p className="hero__sub">
            WinShield watches your folders for mass renames, near-random data, ransom notes
            and touched decoy files, then helps you contain the damage and recover.
          </p>

          <div className="hero__cta">
            <a className="btn btn--flame hero__go" href="#download">
              Get the Windows app
              <span className="hero__go-dot" aria-hidden="true"><ArrowRight /></span>
            </a>
            <a className="hero__sec" href="/app/">Try it in your browser</a>
          </div>

          <ul className="hero__stats">
            {stats.map((stat) => (
              <li key={stat.label} className="stat">
                <span className="stat__mark" aria-hidden="true">*</span>
                <span className="stat__value">{stat.value}</span>
                <span className="stat__label">{stat.label}</span>
                <span className="stat__rule" aria-hidden="true" />
              </li>
            ))}
          </ul>
        </div>

        <aside className="hero__ghost" aria-label="Example detections">
          <div className="feed__head">
            <i className="feed__dot" />Live detection feed
            <span className="feed__tag">example</span>
          </div>
          <ul className="feed__list">
            {feed.map((f) => (
              <li key={f.who}>
                <span className={`feed__sev feed__sev--${f.sev}`}>{f.tag}</span>
                <b>{f.what}</b>
                <span>{f.who}</span>
              </li>
            ))}
          </ul>
        </aside>
      </div>

      <div className="hero__foot">
        <span className="hero__watermark" aria-hidden="true">SHIELD</span>
        <div className="hero__partners">
          <span className="hero__partners-label">Built with</span>
          <ul>
            {partners.map((partner) => (
              <li key={partner.name}>
                {partner.mark}
                <span>{partner.name}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  )
}
