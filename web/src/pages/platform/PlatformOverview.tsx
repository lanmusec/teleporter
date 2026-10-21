import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Alert, Button, Card, Col, Row, Spin, Statistic, Typography } from 'antd'
import { usePlatform } from '../../platform'
import { platformErrorMessage } from '../../platform-api'
import type { PlatformOverview } from '../../types'

export default function PlatformOverviewPage() {
  const { platformApi } = usePlatform()
  const [data, setData] = useState<PlatformOverview | null>(null)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setData(await platformApi<PlatformOverview>('/v1/platform/overview'))
      setErr('')
    } catch (e) {
      setErr(platformErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [platformApi])

  useEffect(() => {
    void load()
  }, [load])

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        平台概览
      </Typography.Title>
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 16 }} />}
      <Spin spinning={loading} tip="加载中…">
        <Row gutter={[12, 12]}>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="用户" value={data?.users ?? 0} />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="团队" value={data?.teams ?? 0} />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="组网" value={data?.networks ?? 0} />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="节点" value={data?.nodes ?? 0} />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic
                title="已停用团队"
                value={data?.suspended_teams ?? 0}
                valueStyle={data && data.suspended_teams > 0 ? { color: '#d92d20' } : undefined}
              />
            </Card>
          </Col>
          <Col flex="1 1 150px">
            <Card size="small">
              <Statistic title="平台管理员" value={data?.platform_admins ?? 0} />
            </Card>
          </Col>
        </Row>
      </Spin>

      <Card size="small" title="运营入口" style={{ marginTop: 16 }}>
        <div className="kicker" style={{ marginBottom: 12 }}>
          平台权限独立于团队角色：平台管理员可跨租户查看用户/团队并执行停用、吊销会话、发送密码重置等运营操作。
          所有写操作写入 scope=platform 审计；平台接口仅在 SaaS 模式开放，私有部署返回 404。
        </div>
        <Alert
          type="info"
          showIcon
          message="平台管理员必须启用 TOTP，且每个会话需在 15 分钟内完成一次二次验证。"
          action={
            <Button size="small" onClick={() => void load()}>
              刷新
            </Button>
          }
        />
        {data && data.suspended_teams > 0 && (
          <Alert
            type="warning"
            showIcon
            style={{ marginTop: 12 }}
            message={`当前有 ${data.suspended_teams} 个团队处于停用状态`}
            action={
              <Link to="/platform/teams">
                <Button size="small">查看团队</Button>
              </Link>
            }
          />
        )}
      </Card>
    </>
  )
}
