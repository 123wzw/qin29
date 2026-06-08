import { Card, Row, Col, Statistic, Progress, List, Tag, Button, Space, Typography } from 'antd'
import {
  BugOutlined,
  AlertOutlined,
  CheckCircleOutlined,
  PlayCircleOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons'

const { Title, Paragraph } = Typography

interface DashboardProps {
  sourceCode: string
  setSourceCode: (code: string) => void
  onAnalyze: () => void
  isAnalyzing: boolean
  analysisResult: any
}

function Dashboard({ sourceCode, setSourceCode, onAnalyze, isAnalyzing, analysisResult }: DashboardProps) {
  const summary = analysisResult?.summary || null
  const findings = analysisResult?.findings || []

  const sampleContracts = [
    {
      name: '重入攻击合约',
      desc: '经典的 DAO 重入攻击示例',
      type: 'reentrancy',
      severity: 'high',
    },
    {
      name: '整数溢出合约',
      desc: '算术溢出漏洞示例',
      type: 'overflow',
      severity: 'high',
    },
    {
      name: '访问控制缺失',
      desc: '敏感函数权限缺失示例',
      type: 'access',
      severity: 'medium',
    },
  ]

  const features = [
    { icon: <ThunderboltOutlined style={{ fontSize: 32, color: '#1890ff' }} />, title: '符号执行', desc: '基于 Z3 SMT 求解器的深度路径分析' },
    { icon: <BugOutlined style={{ fontSize: 32, color: '#cf1322' }} />, title: '漏洞检测', desc: '整数溢出、重入攻击、访问控制等' },
    { icon: <CheckCircleOutlined style={{ fontSize: 32, color: '#389e0d' }} />, title: '形式化验证', desc: '数学证明合约正确性' },
    { icon: <AlertOutlined style={{ fontSize: 32, color: '#faad14' }} />, title: '可视化分析', desc: 'CFG/DDG 图形化展示' },
  ]

  return (
    <div>
      <Card style={{ marginBottom: 24 }}>
        <Title level={2}>欢迎使用 FormalVerify</Title>
        <Paragraph type="secondary">
          基于形式化方法的智能合约安全分析平台，支持符号执行、约束求解和静态分析，
          深入检测整数溢出、重入攻击、访问控制等常见安全漏洞。
        </Paragraph>
        <Space>
          <Button type="primary" size="large" icon={<PlayCircleOutlined />} onClick={onAnalyze} loading={isAnalyzing}>
            开始分析
          </Button>
          <Button size="large">查看文档</Button>
        </Space>
      </Card>

      {summary && (
        <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
          <Col span={6}>
            <Card>
              <Statistic title="总漏洞数" value={summary.total} prefix={<BugOutlined />} />
            </Card>
          </Col>
          <Col span={6}>
            <Card>
              <Statistic
              title="高危"
              value={summary.by_severity?.high || 0}
              valueStyle={{ color: '#cf1322' }}
            />
            </Card>
          </Col>
          <Col span={6}>
            <Card>
              <Statistic
              title="中危"
              value={summary.by_severity?.medium || 0}
              valueStyle={{ color: '#faad14' }}
            />
            </Card>
          </Col>
          <Col span={6}>
            <Card>
              <Statistic
              title="低危"
              value={summary.by_severity?.low || 0}
              valueStyle={{ color: '#389e0d' }}
            />
            </Card>
          </Col>
        </Row>
      )}

      <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
          {features.map((feature, idx) => (
            <Col span={6} key={idx}>
              <Card hoverable style={{ textAlign: 'center' }}>
                <div style={{ marginBottom: 12 }}>{feature.icon}</div>
                <Title level={4}>{feature.title}</Title>
                <Paragraph type="secondary">{feature.desc}</Paragraph>
              </Card>
            </Col>
          ))}
        </Row>

      <Card title="示例合约">
        <List
          grid={{ gutter: 16, column: 3 }}
          dataSource={sampleContracts}
          renderItem={(item) => (
            <List.Item>
              <Card hoverable>
              <Card.Meta
                title={item.name}
                description={item.desc}
              />
              <div style={{ marginTop: 12 }}>
                <Tag color={item.severity === 'high' ? 'red' : item.severity === 'medium' ? 'orange' : 'green'}>
                  {item.severity.toUpperCase()}
                </Tag>
              </div>
            </Card>
            </List.Item>
          )}
        />
      </Card>
    </div>
  )
}

export default Dashboard
