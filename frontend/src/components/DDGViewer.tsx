import { useEffect, useRef, useState } from 'react'
import { Card, Select, Tabs, Spin, Empty, Button, Space } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { Network } from 'vis-network/standalone'
import { DataSet } from 'vis-data/standalone'

interface DDGViewerProps {
  sourceCode: string
  analysisResult: any
}

function DDGViewer({ sourceCode, analysisResult }: DDGViewerProps) {
  const containerRef = useRef<HTMLDivElement>(null)
  const [selectedFunction, setSelectedFunction] = useState<string>('')
  const [loading, setLoading] = useState(false)
  const networkRef = useRef<Network | null>(null)

  const ddgs = analysisResult?.ddgs || {}
  const functionKeys = Object.keys(ddgs)

  useEffect(() => {
    if (functionKeys.length > 0 && !selectedFunction) {
      setSelectedFunction(functionKeys[0])
    }
  }, [functionKeys])

  useEffect(() => {
    if (!containerRef.current || !selectedFunction || !ddgs[selectedFunction]) return

    const ddg = ddgs[selectedFunction]
    const nodes = new DataSet(
      ddg.nodes.map((node: any) => ({
        id: node.id,
        label: node.opcode + '\n' + (node.result || ''),
        title: `操作码: ${node.opcode}\n结果: ${node.result}\n操作数: ${node.operands?.join(', ')}`,
        shape: 'ellipse',
        color: {
          background: node.bb ? '#fff7e6' : '#f6ffed',
          border: node.bb ? '#faad14' : '#52c41a',
        },
        group: node.bb || 'default',
      }))
    )

    const edges = new DataSet(
      ddg.edges.map((edge: any, idx: number) => ({
        id: idx,
        from: edge.from,
        to: edge.to,
        label: edge.variable || '',
        arrows: 'to',
        color: { color: '#fa8c16' },
        font: { align: 'top' },
      }))
    )

    const options = {
      layout: {
        hierarchical: false,
      },
      nodes: {
        borderWidth: 2,
        size: 25,
      },
      edges: {
        width: 2,
        smooth: {
          type: 'cubicBezier',
        },
      },
      physics: {
        enabled: true,
        barnesHut: {
          gravitationalConstant: -3000,
          centralGravity: 0.3,
          springLength: 150,
          springConstant: 0.04,
        },
      },
      interaction: {
        hover: true,
        tooltipDelay: 100,
        zoomView: true,
        dragView: true,
      },
    }

    if (networkRef.current) {
      networkRef.current.destroy()
    }

    networkRef.current = new Network(containerRef.current, { nodes, edges }, options)

    return () => {
      if (networkRef.current) {
        networkRef.current.destroy()
        networkRef.current = null
      }
    }
  }, [selectedFunction, ddgs])

  return (
    <Card
      title="数据依赖图 (DDG)"
      extra={
        <Space>
          <Select
            style={{ width: 250 }}
            value={selectedFunction}
            onChange={setSelectedFunction}
            placeholder="选择函数"
            options={functionKeys.map((key) => ({ label: key, value: key }))}
          />
          <Button icon={<ReloadOutlined />}>
            刷新
          </Button>
        </Space>
      }
    >
      <Spin spinning={loading}>
        {functionKeys.length === 0 ? (
          <Empty description="请先运行分析以生成 DDG" />
        ) : (
          <div ref={containerRef} className="graph-container" />
        )}
      </Spin>
    </Card>
  )
}

export default DDGViewer
