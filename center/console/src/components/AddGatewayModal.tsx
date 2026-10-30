import { useEffect, useRef, useState } from 'react'
import { Alert, Button, Col, Input, Modal, Row, Spin, Tag, message } from 'antd'
import { CopyOutlined } from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import { api, enc } from '../api'
import type { GatewayInvite, Healthz } from '../types'

interface Props {
  open: boolean
  network: string
  onClose: () => void
  onCreated?: () => void
}

interface CreateResp {
  invite: GatewayInvite
  plaintext: string
}

export default function AddGatewayModal({ open, network, onClose, onCreated }: Props) {
  const { t } = useTranslation()
  const [health, setHealth] = useState<Healthz | null>(null)
  const [healthLoading, setHealthLoading] = useState(false)
  const [plaintext, setPlaintext] = useState<string | null>(null)
  const [displayName, setDisplayName] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const openRef = useRef(open)

  useEffect(() => {
    openRef.current = open
  }, [open])

  useEffect(() => {
    if (!open) {
      // Plaintext lives only in component state; it is cleared on close and never written to browser storage or the URL.
      setPlaintext(null)
      setDisplayName('')
      setHealth(null)
      setErr('')
      setBusy(false)
      return
    }
    setPlaintext(null)
    setDisplayName('')
    setHealth(null)
    setErr('')
    setHealthLoading(true)
    let cancelled = false
    api<Healthz>('/v1/healthz')
      .then((hz) => {
        if (!cancelled) setHealth(hz)
      })
      .catch(() => {
        // A failed health fetch does not block invite creation; it only degrades the displayed config.
        if (!cancelled) setHealth(null)
      })
      .finally(() => {
        if (!cancelled) setHealthLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [open])

  const endpoint = health?.enroll_endpoints?.[0] ?? ''
  const peerID = health?.peer_id ?? ''
  const configReady = Boolean(endpoint && peerID)
  const registry = configReady ? `${endpoint}/p2p/${peerID}` : ''
  const snippet =
    plaintext && configReady
      ? `tcenter_endpoints:\n  - ${JSON.stringify(registry)}\nenroll_token: ${JSON.stringify(plaintext)}\n`
      : ''

  const copy = (text: string) => {
    if (!text) return
    if (!navigator.clipboard) {
      message.error(t('addGateway.copyUnsupported'))
      return
    }
    navigator.clipboard.writeText(text).then(
      () => message.success(t('addGateway.copied')),
      () => message.error(t('addGateway.copyFailed')),
    )
  }

  const create = async () => {
    setBusy(true)
    setErr('')
    try {
      const res = await api<CreateResp>(
        `/v1/networks/${enc(network)}/gateway-invites`,
        {
          method: 'POST',
          body: JSON.stringify({ display_name: displayName.trim() }),
        },
      )
      if (!openRef.current) return
      setPlaintext(res.plaintext)
      onCreated?.()
    } catch (e) {
      if (openRef.current) setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const close = () => {
    setPlaintext(null)
    setErr('')
    onClose()
  }

  return (
    <Modal
      title={plaintext ? t('addGateway.titleCreated') : t('addGateway.title')}
      open={open}
      width={plaintext ? 720 : 560}
      onOk={() => (plaintext ? close() : void create())}
      confirmLoading={busy}
      onCancel={close}
      okText={plaintext ? t('addGateway.okSaved') : t('addGateway.generate')}
      cancelText={t('common.cancel')}
      cancelButtonProps={
        plaintext
          ? { style: { display: 'none' } }
          : { disabled: busy }
      }
      closable={!busy}
      maskClosable={false}
    >
      {!plaintext && (
        <div style={{ marginBottom: 16 }}>
          <div className="kicker" style={{ marginBottom: 4 }}>
            {t('addGateway.nameLabel')}
          </div>
          <Input
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            maxLength={64}
            placeholder={t('addGateway.namePlaceholder')}
            disabled={busy}
          />
          <div className="kicker" style={{ marginTop: 4 }}>
            {t('addGateway.nameHint')}
          </div>
        </div>
      )}
      {plaintext ? (
        <>
          <Alert
            type="warning"
            showIcon
            message={t('addGateway.saveWarning')}
            style={{ marginBottom: 12 }}
          />
          <div className="kicker" style={{ marginBottom: 4 }}>
            {t('addGateway.plaintextLabel')}
          </div>
          <Row gutter={8} style={{ marginBottom: 12 }}>
            <Col flex="auto">
              <Input
                readOnly
                value={plaintext}
                className="mono"
                onFocus={(e) => e.target.select()}
              />
            </Col>
            <Col>
              <Button icon={<CopyOutlined />} onClick={() => copy(plaintext)}>
                {t('addGateway.copy')}
              </Button>
            </Col>
          </Row>

          <Alert
            type="info"
            showIcon
            message={t('addGateway.validityNote')}
            style={{ marginBottom: 12 }}
          />

          {healthLoading && (
            <div style={{ marginBottom: 12 }}>
              <Spin size="small" /> <span className="kicker">{t('addGateway.loading')}</span>
            </div>
          )}
          {!healthLoading && !configReady && (
            <Alert
              type="warning"
              showIcon
              message={t('addGateway.noEndpoints')}
              style={{ marginBottom: 12 }}
            />
          )}

          <div className="kicker" style={{ marginBottom: 4 }}>
            {t('addGateway.registryLabel')}
          </div>
          <Row gutter={8} style={{ marginBottom: 12 }}>
            <Col flex="auto">
              <Input
                readOnly
                disabled={!configReady}
                value={registry}
                className="mono"
                placeholder={t('addGateway.missingEndpoints')}
                onFocus={(e) => e.target.select()}
              />
            </Col>
            <Col>
              <Button
                icon={<CopyOutlined />}
                disabled={!configReady}
                onClick={() => copy(registry)}
              >
                {t('addGateway.copy')}
              </Button>
            </Col>
          </Row>

          {configReady && (
            <>
              <div className="kicker" style={{ marginBottom: 4 }}>
                {t('addGateway.configLabel')}
              </div>
              <Input.TextArea
                readOnly
                value={snippet}
                className="mono"
                autoSize={{ minRows: 4, maxRows: 6 }}
                onFocus={(e) => e.target.select()}
              />
              <Row justify="space-between" align="middle" style={{ marginTop: 8 }}>
                <Col flex="auto">
                  <span className="kicker">{t('addGateway.configHint')}</span>
                </Col>
                <Col>
                  <Button icon={<CopyOutlined />} onClick={() => copy(snippet)}>
                    {t('addGateway.copyConfig')}
                  </Button>
                </Col>
              </Row>
            </>
          )}
        </>
      ) : (
        <>
          <p className="kicker" style={{ marginTop: 0 }}>
            {t('addGateway.intro')}
          </p>
          <div style={{ marginBottom: 12 }}>
            <span className="kicker">{t('addGateway.networkLabel')}</span>{' '}
            <Tag className="mono">{network}</Tag>
          </div>
          {err && <Alert type="error" showIcon message={err} style={{ marginBottom: 12 }} />}
          <Alert type="info" showIcon message={t('addGateway.validityNote')} />
        </>
      )}
    </Modal>
  )
}
