import { useEffect, useRef, useState } from 'react'
import { Card, Select, Tabs, Spin, Empty, Button, Space } from 'antd'
import { ReloadOutlined } from '@ant-design/icons'
import { Network } from 'vis-network/standalone'
import { DataSet } from 'vis-data/standalone'

interface CFGViewerProps {
  sourceCode: string
  analysisResult: any
}

function CFGViewer({ sourceCode, analysisResult }: CFGViewerProps) {
  const containerRef = useRef<HTMLDivElement>(null)
  const [selectedFunction, setSelectedFunction] = useState<string>('')
  const [loading, setLoading] = useState(false)
  const networkRef = useRef<Network | null>(null)

  const cfgs = analysisResult?.cfgs || {}
  const functionKeys = Object.keys(cfgs)

  useEffect(() => {
    if (functionKeys.length > 0 && !selectedFunction) {
      setSelectedFunction(functionKeys[0])
    }
  }, [functionKeys])

  useEffect(() => {
    if (!containerRef.current || !selectedFunction || !cfgs[selectedFunction]) return

    const cfg = cfgs[selectedFunction]
    const nodes = new DataSet(
      cfg.nodes.map((node: any) => ({
        id: node.name,
        label: node.name + '\n' + node.instructions?.length + ' instrs',
        shape: 'box',
        color: {
          background: '#e6f7ff',
          border: '#1890ff',
        },
        font: { align: 'left' },
      }))
    )

    const edges = new DataSet(
      cfg.edges.map((edge: any, idx: number) => ({
        id: idx,
        from: edge.from,
        to: edge.to,
        arrows: 'to',
        color: { color: '#1890ff' },
      }))
    )

    const options = {
      layout: {
        hierarchical: {
          enabled: true,
          direction: 'UD',
          sortMethod: 'directed',
          levelSeparation: 100,
          nodeSpacing: 150,
        },
      },
      nodes: {
        borderWidth: 2,
        size: 30,
      },
      edges: {
        width: 2,
      },
      physics: false,
      interaction: {
        hover: true,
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
  }, [selectedFunction, cfgs])

  const handleReload = () => {
    loadCFG()
  }

  const loadCFG = async () => {
    setLoading(true)
    try {
      const response = await fetch('/api/cfg', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: sourceCode }),
      })
      const data = await response.json()
      if (data.success) {
        if (analysisResult) {
          analysisResult.cfgs = data.cfgs
        }
      }
    } catch (error) {
      console.error('加载 CFG 失败:', error)
    }
    setLoading(false)
  }

  return (
    <Card
      title="控制流图 (CFG)"
      extra={
        <Space>
          <Select
            style={{ width: 250 }}
            value={selectedFunction}
            onChange={setSelectedFunction}
            placeholder="选择函数"
            options={functionKeys.map((key) => ({ label: key, value: key }))}
          />
          <Button icon={<ReloadOutlined />} onClick={handleReload}>
            刷新
          </Button>
        </Space>
      }
    >
      <Spin spinning={loading}>
        {functionKeys.length === 0 ? (
          <Empty description="请先运行分析以生成 CFG" />
        ) : (
          <div ref={containerRef} className="graph-container" />
        )}
      </Spin>
    </Card>
  )
}

export default CFGViewer
