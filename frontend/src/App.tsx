import { useState } from 'react'
import { Layout, Menu } from 'antd'
import {
  CodeOutlined,
  BugOutlined,
  ShareAltOutlined,
  ApartmentOutlined,
  DashboardOutlined,
} from '@ant-design/icons'
import CodeEditor from './components/CodeEditor'
import FindingsPanel from './components/FindingsPanel'
import CFGViewer from './components/CFGViewer'
import DDGViewer from './components/DDGViewer'
import Dashboard from './components/Dashboard'
import './index.css'

const { Header, Content, Sider } = Layout

type ViewType = 'dashboard' | 'analyze' | 'cfg' | 'ddg'

function App() {
  const [currentView, setCurrentView] = useState<ViewType>('dashboard')
  const [sourceCode, setSourceCode] = useState<string>(`// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract VulnerableBank {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        
        balances[msg.sender] -= amount;
    }

    function transfer(address to, uint256 amount) public {
        require(balances[msg.sender] >= amount);
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }

    function getBalance() public view returns (uint256) {
        return balances[msg.sender];
    }
}
`)
  const [analysisResult, setAnalysisResult] = useState<any>(null)
  const [isAnalyzing, setIsAnalyzing] = useState(false)

  const menuItems = [
    { key: 'dashboard', icon: <DashboardOutlined />, label: '概览' },
    { key: 'analyze', icon: <BugOutlined />, label: '漏洞分析' },
    { key: 'cfg', icon: <ApartmentOutlined />, label: '控制流图' },
    { key: 'ddg', icon: <ShareAltOutlined />, label: '数据依赖图' },
  ]

  const handleAnalyze = async () => {
    setIsAnalyzing(true)
    try {
      const response = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: source_code, symbolic: true }),
      })
      const data = await response.json()
      setAnalysisResult(data)
    } catch (error) {
      console.error('分析失败:', error)
    }
    setIsAnalyzing(false)
  }

  return (
    <Layout className="app-container">
      <Header className="app-header">
        <div className="app-logo">
          <CodeOutlined style={{ fontSize: 28 }} />
          FormalVerify - 智能合约形式化验证平台
        </div>
      </Header>
      <Layout>
        <Sider width={200} style={{ background: '#fff' }}>
          <Menu
            mode="inline"
            selectedKeys={[currentView]}
            items={menuItems}
            onClick={({ key }) => setCurrentView(key as ViewType)}
            style={{ height: '100%', borderRight: 0 }}
          />
        </Sider>
        <Layout style={{ padding: '24px' }}>
          <Content
            style={{
              padding: 24,
              margin: 0,
              minHeight: 280,
              background: '#fff',
              borderRadius: 8,
            }}
          >
            {currentView === 'dashboard' && (
              <Dashboard
                sourceCode={sourceCode}
                setSourceCode={setSourceCode}
                onAnalyze={handleAnalyze}
                isAnalyzing={isAnalyzing}
                analysisResult={analysisResult}
              />
            )}
            {currentView === 'analyze' && (
              <div className="analysis-layout">
                <div className="analysis-left">
                  <CodeEditor
                    value={sourceCode}
                    onChange={setSourceCode}
                    onAnalyze={handleAnalyze}
                    isAnalyzing={isAnalyzing}
                  />
                </div>
                <div className="analysis-right">
                  <FindingsPanel findings={analysisResult?.findings || []} />
                </div>
              </div>
            )}
            {currentView === 'cfg' && (
              <CFGViewer sourceCode={sourceCode} analysisResult={analysisResult} />
            )}
            {currentView === 'ddg' && (
              <DDGViewer sourceCode={sourceCode} analysisResult={analysisResult} />
            )}
          </Content>
        </Layout>
      </Layout>
    </Layout>
  )
}

export default App
