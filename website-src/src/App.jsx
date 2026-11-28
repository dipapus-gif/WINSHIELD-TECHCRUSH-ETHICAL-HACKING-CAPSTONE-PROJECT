import { useEffect } from 'react'
import Navbar from './components/Navbar.jsx'
import Hero from './components/Hero.jsx'
import Sections from './components/Sections.jsx'

export default function App() {
  useEffect(() => {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const els = [...document.querySelectorAll('[data-reveal]')]
    // stagger siblings
    els.forEach((el) => {
      const sibs = [...el.parentElement.children].filter((c) => c.hasAttribute('data-reveal'))
      el.style.setProperty('--i', String(sibs.indexOf(el)))
    })
    if (reduce || !('IntersectionObserver' in window)) {
      els.forEach((el) => el.classList.add('is-in'))
    } else {
      const io = new IntersectionObserver((entries) => {
        entries.forEach((e) => { if (e.isIntersecting) { e.target.classList.add('is-in'); io.unobserve(e.target) } })
      }, { threshold: 0.15, rootMargin: '0px 0px -6% 0px' })
      els.forEach((el) => io.observe(el))
    }

    // scroll progress bar + glass nav
    const root = document.documentElement
    const onScroll = () => {
      const max = root.scrollHeight - window.innerHeight
      root.style.setProperty('--progress', max > 0 ? String(window.scrollY / max) : '0')
      root.classList.toggle('is-scrolled', window.scrollY > 40)
    }
    onScroll()
    window.addEventListener('scroll', onScroll, { passive: true })

    // cursor-follow glow on cards, badge parallax
    const onMove = (e) => {
      const card = e.target.closest?.('.card, .steps li, .ed')
      if (card) {
        const r = card.getBoundingClientRect()
        card.style.setProperty('--x', `${e.clientX - r.left}px`)
        card.style.setProperty('--y', `${e.clientY - r.top}px`)
      }
      if (!reduce) {
        root.style.setProperty('--mx', String((e.clientX / window.innerWidth - 0.5) * 2))
        root.style.setProperty('--my', String((e.clientY / window.innerHeight - 0.5) * 2))
      }
    }
    window.addEventListener('pointermove', onMove, { passive: true })
    return () => { window.removeEventListener('scroll', onScroll); window.removeEventListener('pointermove', onMove) }
  }, [])

  return (
    <>
      <div className="progress" aria-hidden="true" />
      <a className="skip-link" href="#main">Skip to content</a>
      <Navbar />
      <main id="main">
        <Hero />
        <Sections />
      </main>
    </>
  )
}
