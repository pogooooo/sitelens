import type { ReactNode } from 'react'
import { CircleAlert, type LucideIcon } from 'lucide-react'

export function Title({ label, title, description, aside }: { label: string, title: string, description: string, aside?: ReactNode }) {
  return <div className="page-title"><div>{label && <div className="eyebrow">{label}</div>}<h1>{title}</h1><p>{description}</p></div>{aside}</div>
}

export function CardTitle({ icon: Icon, title, description }: { icon: LucideIcon, title: string, description: string }) {
  return <div className="card-title"><span className="tile"><Icon size={20} /></span>
    <div><h2>{title}</h2><p>{description}</p></div>
  </div>
}

export function Notice({ children, error = false }: { children: ReactNode, error?: boolean }) {
  return <div className={'notice ' + (error ? 'error' : '')} role={error ? 'alert' : 'status'}>
    <CircleAlert size={17} /><div>{children}</div>
  </div>
}

export function Empty({ icon: Icon, title, text }: { icon: LucideIcon, title: string, text: string }) {
  return <div className="empty"><span className="tile"><Icon size={22} /></span><strong>{title}</strong><p>{text}</p></div>
}
