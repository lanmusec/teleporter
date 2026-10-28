import { Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, RequireAuth, RequireSystemAdmin } from './auth'
import ConsoleLayout from './layout/ConsoleLayout'
import Audit from './pages/Audit'
import Login from './pages/Login'
import NetworkDetail from './pages/NetworkDetail'
import Networks from './pages/Networks'
import Overview from './pages/Overview'
import Relays from './pages/Relays'
import UserDetail from './pages/UserDetail'
import Users from './pages/Users'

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
          <Route path="/tokens" element={<Navigate to="/networks" replace />} />
          <Route path="/relays" element={<Relays />} />
          <Route
            path="/users"
            element={
              <RequireSystemAdmin>
                <Users />
              </RequireSystemAdmin>
            }
          />
          <Route
            path="/users/:id"
            element={
              <RequireSystemAdmin>
                <UserDetail />
              </RequireSystemAdmin>
            }
          />
          <Route
            path="/audit"
            element={
              <RequireSystemAdmin>
                <Audit />
              </RequireSystemAdmin>
            }
          />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AuthProvider>
  )
}
