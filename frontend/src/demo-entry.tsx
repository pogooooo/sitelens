import { createRoot } from 'react-dom/client'
import { Demo } from './demo'
import './style.css'
import './review.css'
import './console.css'

createRoot(document.getElementById('root')!).render(<Demo portable />)
