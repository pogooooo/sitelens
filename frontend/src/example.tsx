import { useNavigate } from 'react-router-dom'
import { Download, FlaskConical } from 'lucide-react'
import { api, apiPrefix, jsonPost } from './api'
import { useAction } from './resource'
import { CardTitle, Notice } from './ui'
import { GrantLink } from './grant-link'
import { useWorkspace } from './workspace'

export function ExampleHarDownload() {
  return <a className="button secondary" href={apiPrefix + '/examples/sample.har'} download="sitelens-example.har">
    <Download size={16} /> HAR 예시 다운로드
  </a>
}

export function ExampleCard() {
  const { session } = useWorkspace()
  const navigate = useNavigate()
  const har = useAction()
  return <section className="card padded">
    <CardTitle icon={FlaskConical} title="내장 시험 예제"
      description="준비된 브라우저 통신 기록으로 HAR 분석을 체험합니다." />
    <div className="actions">
      <ExampleHarDownload />
      <button className="button secondary" type="button" disabled={!session.scan_authorized || har.busy}
        onClick={() => void har.run(() => api<{ id: string }>('/examples/project', jsonPost({})),
          project => navigate('/projects/' + project.id + '/setup'))}>
        {har.busy ? '예제 프로젝트 준비 중…' : '예제 HAR 업로드 열기'}
      </button>
    </div>
    {!session.scan_authorized && <Notice>예제 실행에는 검사 권한이 필요합니다. <GrantLink /></Notice>}
    {har.error && <Notice error>{har.error}</Notice>}
  </section>
}
