import { Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, RequireAuth } from './auth'
import ConsoleLayout from './layout/ConsoleLayout'
import Login from './pages/Login'
import Metrics from './pages/Metrics'
import NetworkDetail from './pages/NetworkDetail'
import Networks from './pages/Networks'
import Overview from './pages/Overview'
import Relays from './pages/Relays'

export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          element={
            <RequireAuth>
              <ConsoleLayout />
            </RequireAuth>
          }
        >
          <Route index element={<Overview />} />
          <Route path="/networks" element={<Networks />} />
          <Route path="/networks/:id" element={<NetworkDetail />} />
          <Route path="/relays" element={<Relays />} />
          <Route path="/metrics" element={<Metrics />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AuthProvider>
  )
}
