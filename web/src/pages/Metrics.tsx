import { Card, Typography } from 'antd'

export default function Metrics() {
  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        指标
      </Typography.Title>
      <Card size="small" title="Prometheus 指标">
        <p className="kicker" style={{ marginTop: 0 }}>
          控制台不内嵌图表；生产监控建议 Grafana 直连指标端点（已具备 olreg RPC 直方图、网关数据面 /
          打洞 / 中继预留等指标）。
        </p>
        <p className="mono" style={{ marginBottom: 0 }}>
          http://127.0.0.1:9101/metrics
        </p>
        <p className="kicker" style={{ marginBottom: 0 }}>
          地址取自 olreg 配置 metrics_listen（默认仅绑定本机；远程访问请经 ssh 隧道或自行暴露）。
        </p>
      </Card>
    </>
  )
}
