import { useEffect, useRef } from 'react'

// Gold "shooting streak" field, the stand-in for a video loop. Pure canvas, no assets.
export default function Backdrop() {
  const ref = useRef(null)

  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas.getContext('2d')
    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    let w = 0, h = 0, raf = 0
    const streaks = []

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      w = canvas.clientWidth; h = canvas.clientHeight
      canvas.width = w * dpr; canvas.height = h * dpr
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    const spawn = (anywhere) => ({
      x: Math.random() * (w + 300),
      y: anywhere ? Math.random() * h : -40,
      len: 40 + Math.random() * 110,
      v: 1.2 + Math.random() * 3.2,
      a: 0.25 + Math.random() * 0.65,
      t: 0.8 + Math.random() * 1.4,
    })
    const count = () => Math.round(Math.min(70, Math.max(24, (w * h) / 22000)))

    const frame = () => {
      ctx.clearRect(0, 0, w, h)
      for (const s of streaks) {
        // travel down and to the left at a fixed slant
        const dx = -0.62, dy = 1
        const x2 = s.x - dx * s.len * 0.62, y2 = s.y - dy * s.len
        const g = ctx.createLinearGradient(s.x, s.y, x2, y2)
        g.addColorStop(0, `rgba(255, 214, 92, ${s.a})`)
        g.addColorStop(1, 'rgba(255, 190, 40, 0)')
        ctx.strokeStyle = g; ctx.lineWidth = s.t; ctx.lineCap = 'round'
        ctx.beginPath(); ctx.moveTo(s.x, s.y); ctx.lineTo(x2, y2); ctx.stroke()
        if (!still) { s.x += dx * s.v; s.y += dy * s.v }
        if (s.y - s.len > h || s.x < -200) Object.assign(s, spawn(false))
      }
      if (!still) raf = requestAnimationFrame(frame)
    }

    resize()
    for (let i = 0; i < count(); i++) streaks.push(spawn(true))
    frame()
    const onResize = () => { resize(); if (still) frame() }
    window.addEventListener('resize', onResize)
    return () => { cancelAnimationFrame(raf); window.removeEventListener('resize', onResize) }
  }, [])

  return <canvas ref={ref} className="hero__canvas" aria-hidden="true" />
}
