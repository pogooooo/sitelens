import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { Braces, Check, ChevronLeft, ChevronRight, Copy, ScanSearch, X } from 'lucide-react'

export function Logo() {
  return (
    <span className="lens-logo">
      <svg width="32" height="32" viewBox="0 0 36 36" fill="none" aria-hidden="true">
        <path
          d="M13 4H8Q4 4 4 8V13 M23 4H28Q32 4 32 8V13 M32 23V28Q32 32 28 32H23 M4 23V28Q4 32 8 32H13"
          stroke="currentColor"
          strokeWidth="3.7"
          strokeLinecap="round"
        />
        <circle cx="18" cy="18" r="7.6" stroke="currentColor" strokeWidth="3.8" />
        <circle cx="18" cy="18" r="2.1" fill="currentColor" />
      </svg>
      SiteLens
    </span>
  )
}

export function Dialog({ title, close, children }: { title: string; close: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  const name = useId()
  useEffect(() => {
    const element = ref.current!
    element.showModal()
    return () => element.close()
  }, [])
  return (
    <dialog className="lens-dialog" aria-labelledby={name} ref={ref} onCancel={close}>
      <div className="lens-between">
        <h2 id={name}>{title}</h2>
        <button type="button" className="lens-icon" aria-label="닫기" onClick={close}>
          <X size={20} />
        </button>
      </div>
      {children}
    </dialog>
  )
}

export function Stepper({ previous, next }: { previous?: () => void; next?: () => void }) {
  return (
    <div className="lens-stepper">
      <button className="lens-icon" aria-label="이전 문제" disabled={!previous} onClick={previous}>
        <ChevronLeft size={17} />
      </button>
      <button className="lens-icon" aria-label="다음 문제" disabled={!next} onClick={next}>
        <ChevronRight size={17} />
      </button>
    </div>
  )
}

export function RiskMark({ level, label }: { level: string; label: string }) {
  return (
    <span className={'level-mark ' + level} role="img" aria-label={label} title={label}>
      <i />
      <i />
      <i />
    </span>
  )
}

export function Observation({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="lens-note">
      <ScanSearch size={21} />
      <div>
        <h3>{title}</h3>
        {children}
      </div>
    </section>
  )
}

export function EvidenceBlock({ title, lines }: { title: string; lines: [string, string][] }) {
  const [feedback, setFeedback] = useState('')
  useEffect(() => {
    if (!feedback) return
    const timer = window.setTimeout(() => setFeedback(''), 2600)
    return () => clearTimeout(timer)
  }, [feedback])
  async function copy() {
    try {
      await navigator.clipboard.writeText(lines.map(([k, v]) => k + '  ' + v).join('\n'))
      setFeedback('복사됨')
    } catch {
      setFeedback('직접 선택해 복사하세요')
    }
  }
  return (
    <section className="lens-code">
      <div className="lens-codebar">
        <Braces size={16} />
        {title}
        <span role="status">{feedback}</span>
        <button
          className="lens-icon"
          type="button"
          onClick={copy}
          aria-label="표시된 증거 요약 복사"
          title="표시된 증거 요약 복사"
        >
          {feedback === '복사됨' ? <Check size={16} /> : <Copy size={16} />}
        </button>
      </div>
      <div className="lens-lines">
        {lines.map(([k, v], i) => (
          <div key={i}>
            <small aria-hidden="true">{String(i + 1).padStart(2, '0')}</small>
            <code>
              <b>{k}</b> {v}
            </code>
          </div>
        ))}
      </div>
    </section>
  )
}

export function useSelectedRow(selected: string, filter: string) {
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const wrap = box.current,
      row = wrap?.querySelector<HTMLElement>('[aria-pressed="true"]')
    if (!wrap || !row) return
    // Keep the current item visible when the list switches between columns and cards.
    function reveal(container: HTMLElement, item: HTMLElement) {
      const frame = container.getBoundingClientRect(),
        target = item.getBoundingClientRect()
      if (target.left < frame.left || target.right > frame.right)
        container.scrollLeft += target.left - frame.left - parseFloat(getComputedStyle(container).paddingLeft)
      if (target.top < frame.top || target.bottom > frame.bottom) container.scrollTop += target.top - frame.top
    }
    reveal(wrap, row)
    const resize = new ResizeObserver(() => reveal(wrap, row))
    resize.observe(wrap)
    return () => resize.disconnect()
  }, [selected, filter])
  return box
}
