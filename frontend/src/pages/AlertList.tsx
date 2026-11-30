// CyberSleuth AI – Alerts Page
// Member 3: Frontend & Security Visualization
import { useEffect, useState } from 'react'
import { Select, Space, Typography, Spin, Card, message } from 'antd'
import { CheckCircleOutlined } from '@ant-design/icons'
import { listAlerts, runInvestigation, updateAlertStatus } from '../services/api'
import AlertCard from '../components/AlertCard'
import type { Alert } from '../types'

const { Title } = Typography

export default function AlertList() {
  const [alerts,   setAlerts]   = useState<Alert[]>([])
  const [loading,  setLoading]  = useState(true)
  const [status,   setStatus]   = useState<string | undefined>()
  const [severity, setSeverity] = useState<string | undefined>()

  const load = async () => {
    setLoading(true)
    try {
      const data = await listAlerts({ status, severity, limit: 100 })
      setAlerts(data)
    } catch {
      message.error('Failed to load alerts')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [status, severity])  // eslint-disable-line

  const handleInvestigate = async (alertId: string) => {
    try {
      await runInvestigation([alertId])
      message.success('Investigation started! Check the Incidents tab.')
      load()
    } catch {
      message.error('Failed to start investigation')
    }
  }

  const handleStatusChange = async (alertId: string, nextStatus: string) => {
    try {
      await updateAlertStatus(alertId, nextStatus)
      message.success('Alert updated')
      load()
    } catch {
      message.error('Failed to update alert')
    }
  }

  return (
    <div>
      <Space style={{ marginBottom: 16 }} align="center" wrap>
        <Title level={4} style={{ color: '#e6edf3', margin: 0 }}>
          Security Alerts ({alerts.length})
        </Title>
        <Select
          allowClear
          placeholder="Filter by status"
          options={[
            { value: 'open',           label: 'Open' },
            { value: 'investigating',  label: 'Investigating' },
            { value: 'resolved',       label: 'Resolved' },
            { value: 'false_positive', label: 'False Positive' },
          ]}
          onChange={setStatus}
          style={{ width: 170 }}
        />
        <Select
          allowClear
          placeholder="Filter by severity"
          options={[
            { value: 'critical', label: 'Critical' },
            { value: 'high',     label: 'High' },
            { value: 'medium',   label: 'Medium' },
            { value: 'low',      label: 'Low' },
          ]}
          onChange={setSeverity}
          style={{ width: 170 }}
        />
      </Space>

      {loading ? (
        <Spin style={{ display: 'block', marginTop: 60 }} />
      ) : alerts.length === 0 ? (
        <Card style={{ background: '#161b22', border: '1px solid #30363d' }}>
          <CheckCircleOutlined style={{ color: '#52c41a', marginRight: 8 }} />
          <span style={{ color: '#8b949e' }}>No alerts match the selected filters.</span>
        </Card>
      ) : (
        alerts.map((a) => (
          <AlertCard
            key={a.alert_id}
            alert={a}
            onInvestigate={handleInvestigate}
            onStatusChange={handleStatusChange}
          />
        ))
      )}
    </div>
  )
}
