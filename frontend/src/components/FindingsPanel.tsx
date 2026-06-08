import { Card, List, Tag, Collapse, Typography, Empty, Badge, Space } from 'antd'
import {
  AlertOutlined,
  BugOutlined,
  WarningOutlined,
  InfoCircleOutlined,
  CheckCircleOutlined,
} from '@ant-design/icons'

const { Title, Paragraph, Text } = Typography
const { Panel } = Collapse

interface VulnerabilityFinding {
  id: string
  name: string
  type: string
  severity: string
  description: string
  source_loc: {
    file: string
    line: number
    column: number
  } | null
  trigger_condition: string
  counterexample: any
  recommendations: string[]
  confidence: number
  cwe: string[]
}

interface FindingsPanelProps {
  findings: VulnerabilityFinding[]
}

function FindingsPanel({ findings }: FindingsPanelProps) {
  const getSeverityIcon = (severity: string) => {
    switch (severity) {
      case 'critical':
        return <AlertOutlined style={{ color: '#cf1322' }} />
      case 'high':
        return <BugOutlined style={{ color: '#fa541c' }} />
      case 'medium':
        return <WarningOutlined style={{ color: '#faad14' }} />
      case 'low':
        return <InfoCircleOutlined style={{ color: '#389e0d' }} />
      default:
        return <InfoCircleOutlined />
    }
  }

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical':
        return '#cf1322'
      case 'high':
        return '#fa541c'
      case 'medium':
        return '#faad14'
      case 'low':
        return '#389e0d'
      default:
        return '#1890ff'
    }
  }

  const getSeverityLabel = (severity: string) => {
    return severity.toUpperCase()
  }

  const severityOrder = ['critical', 'high', 'medium', 'low', 'info']
  const sortedFindings = [...findings].sort(
    (a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity)
  )

  return (
    <Card title={`漏洞发现 (${findings.length})`} style={{ flex: 1, overflowY: 'auto' }}>
      {findings.length === 0 ? (
        <Empty description="暂无漏洞发现" image={Empty.PRESENTED_IMAGE_SIMPLE} />
      ) : (
        <List
          dataSource={sortedFindings}
          renderItem={(item) => (
            <List.Item className={`vulnerability-card severity-${item.severity}`}>
              <List.Item.Meta
                avatar={getSeverityIcon(item.severity)}
                title={
                  <Space>
                    <span>{item.name}</span>
                    <Tag color={getSeverityColor(item.severity)}>
                      {getSeverityLabel(item.severity)}
                    </Tag>
                    <Tag color="blue">{Math.round(item.confidence * 100)}% 置信度</Tag>
                  </Space>
                }
                description={
                  <Collapse ghost size="small">
                    <Panel header="查看详情" key="details">
                      <Paragraph type="secondary">{item.description}</Paragraph>
                      
                      {item.source_loc && (
                        <div style={{ marginBottom: 12 }}>
                          <Text strong>位置: </Text>
                          <Text code>{item.source_loc.file}:{item.source_loc.line}</Text>
                        </div>
                      )}
                      
                      {item.trigger_condition && (
                        <div style={{ marginBottom: 12 }}>
                          <Text strong>触发条件: </Text>
                          <Text>{item.trigger_condition}</Text>
                        </div>
                      )}
                      
                      {item.counterexample && (
                        <div style={{ marginBottom: 12 }}>
                          <Text strong>反例: </Text>
                          <pre style={{ background: '#f5f5f5', padding: 8, borderRadius: 4, overflowX: 'auto' }}>
                            {typeof item.counterexample === 'string' 
                              ? item.counterexample 
                              : JSON.stringify(item.counterexample, null, 2)}
                          </pre>
                        </div>
                      )}
                      
                      {item.recommendations && item.recommendations.length > 0 && (
                        <div>
                          <Text strong>修复建议:</Text>
                          <ul style={{ marginTop: 8, paddingLeft: 20 }}>
                            {item.recommendations.map((rec, idx) => (
                              <li key={idx}>{rec}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      
                      {item.cwe && item.cwe.length > 0 && (
                        <div style={{ marginTop: 12 }}>
                          {item.cwe.map((cwe, idx) => (
                            <Tag key={idx}>{cwe}</Tag>
                          ))}
                        </div>
                      )}
                    </Panel>
                  </Collapse>
                }
              />
            </List.Item>
          )}
        />
      )}
    </Card>
  )
}

export default FindingsPanel
