import { Link, useLocation } from 'react-router-dom'

export function GrantLink() {
  const { pathname, search } = useLocation()
  return <Link className="inline-link" to="/access" state={{ returnTo: pathname + search }}>검사 키 요청·등록</Link>
}
