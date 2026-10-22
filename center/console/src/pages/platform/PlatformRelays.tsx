import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Space,
  Spin,
  Typography,
  message,
} from 'antd'
import { ReloadOutlined, SaveOutlined } from '@ant-design/icons'
import { usePlatform } from '../../platform'
import { platformErrorMessage } from '../../platform-api'
import type { RelayConfig } from '../../types'

export default function PlatformRelaysPage() {
  const { platformApi } = usePlatform()
  const [cfg, setCfg] = useState<RelayConfig | null>(null)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [form] = Form.useForm<RelayConfig>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await platformApi<{ config: RelayConfig }>('/v1/platform/relays/config')
      setCfg(res.config)
      form.setFieldsValue(res.config)
      setErr('')
    } catch (e) {
      setErr(platformErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }, [platformApi, form])

  useEffect(() => {
    void load()
  }, [load])

  const save = async (v: RelayConfig) => {
    setSaving(true)
    setErr('')
    try {
      const res = await platformApi<{ config: RelayConfig }>('/v1/platform/relays/config', {
        method: 'PUT',
        body: JSON.stringify(v),
      })
      setCfg(res.config)
      form.setFieldsValue(res.config)
      message.success('中继配置已保存（region 随下次登记生效；配额变更需重启 trelay）')
    } catch (e) {
      setErr(platformErrorMessage(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 0 }}>
        中继配置
      </Typography.Title>
      <Alert
        type="info"
        showIcon
        message="平台级全局中继配置，对所有租户生效"
        description="region 变更随中继下次登记生效（发现侧即读中心值）；max_reservations 与电路配额变更需重启 trelay 生效。写操作写入平台审计。"
        style={{ marginBottom: 16 }}
      />
      {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
      <Card
        size="small"
        title="中继参数"
        extra={
          <Space>
            <Button size="small" icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
              重新加载
            </Button>
            <Button
              size="small"
              type="primary"
              icon={<SaveOutlined />}
              loading={saving}
              disabled={!cfg}
              onClick={() => void form.submit()}
            >
              保存
            </Button>
          </Space>
        }
      >
        <Spin spinning={loading} tip="加载中…">
          <Form<RelayConfig>
            form={form}
            layout="vertical"
            requiredMark={false}
            onFinish={(v) => void save(v)}
            style={{ maxWidth: 520 }}
            disabled={!cfg}
          >
            <Form.Item
              label="区域（region）"
              name="region"
              rules={[{ required: true, whitespace: true, message: '请输入区域标识' }]}
            >
              <Input placeholder="例如 sh-1" maxLength={64} />
            </Form.Item>
            <Form.Item
              label="最大预留数（max_reservations）"
              name="max_reservations"
              rules={[{ required: true, message: '请输入最大预留数' }]}
            >
              <InputNumber min={1} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              label="单电路时长上限（秒）"
              name="circuit_duration_sec"
              rules={[{ required: true, message: '请输入时长上限' }]}
            >
              <InputNumber min={1} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              label="单电路数据上限（字节 / 方向）"
              name="circuit_data_bytes"
              rules={[{ required: true, message: '请输入数据上限' }]}
            >
              <InputNumber min={1} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <div className="kicker">
              默认值：region=default、max_reservations=4096、circuit_duration_sec=120、circuit_data_bytes=134217728（128 MiB）。
            </div>
          </Form>
        </Spin>
      </Card>
    </>
  )
}
