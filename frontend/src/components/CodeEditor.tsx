import { useState } from 'react'
import { Card, Button, Space, Select, Checkbox, Space as AntSpace } from 'antd'
import { PlayCircleOutlined, UploadOutlined } from '@ant-design/icons'
import Editor from '@monaco-editor/react'

interface CodeEditorProps {
  value: string
  onChange: (code: string) => void
  onAnalyze: () => void
  isAnalyzing: boolean
}

function CodeEditor({ value, onChange, onAnalyze, isAnalyzing }: CodeEditorProps) {
  const [detectors, setDetectors] = useState<string[]>(['overflow', 'reentrancy', 'access'])

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (file) {
      const reader = new FileReader()
      reader.onload = (event) => {
        const content = event.target?.result as string
        onChange(content)
      }
      reader.readAsText(file)
    }
  }

  const detectorOptions = [
    { label: '整数溢出', value: 'overflow' },
    { label: '重入攻击', value: 'reentrancy' },
    { label: '访问控制', value: 'access' },
  ]

  return (
    <Card
      title="合约代码"
      extra={
        <Space>
          <label htmlFor="file-upload">
            <input
              id="file-upload"
              type="file"
              accept=".sol"
              style={{ display: 'none' }}
              onChange={handleFileUpload}
            />
            <Button icon={<UploadOutlined />}>上传文件</Button>
          </label>
          <Button
            type="primary"
            icon={<PlayCircleOutlined />}
            onClick={onAnalyze}
            loading={isAnalyzing}
          >
            开始分析
          </Button>
        </Space>
      }
      style={{ flex: 1, display: 'flex', flexDirection: 'column' }}
      bodyStyle={{ flex: 1, padding: 0 }}
    >
      <div style={{ padding: '12px 16px', borderBottom: '1px solid #f0f0f0' }}>
        <AntSpace>
          <span>检测器:</span>
          <Checkbox.Group
            options={detectorOptions}
            value={detectors}
            onChange={(vals) => setDetectors(vals as string[])}
          />
        </AntSpace>
      </div>
      <div className="code-editor-container" style={{ flex: 1, minHeight: 400 }}>
        <Editor
          height="500px"
          defaultLanguage="sol"
          language="sol"
          value={value}
          onChange={(val) => onChange(val || '')}
          theme="vs-dark"
          options={{
            minimap: { enabled: false },
            fontSize: 14,
            lineNumbers: 'on',
            scrollBeyondLastLine: false,
            automaticLayout: true,
          }}
        />
      </div>
    </Card>
  )
}

export default CodeEditor
