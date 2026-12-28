import { h } from 'vue'
import { NButton } from 'naive-ui'

export function scanColumns(headers, showDetails) {
  return headers.map(key => ({
    title: key, key, resizable:true, minWidth:60,
    width: key === 'ID' ? 90 : key === '漏扫类型' ? 110 : ['Finding Name','Raw Scan Result','Advice','Affected Hosts'].includes(key) ? 300 :
      ['Port','Severity'].includes(key) ? 100 : key === 'Scan Date' ? 135 : 175,
    fixed: key === 'ID' ? 'left' : undefined,
    ...(key === 'ID' ? {
      render: row => h(NButton, { text:true, type:'primary', onClick:()=>showDetails(row) },
        { default:()=>row[key] || '详情' })
    } : {
      ellipsis:{ tooltip:{ style:'max-width:min(660px,80vw);max-height:55vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere' } }
    })
  }))
}

export function saveScanFile(blob, name) {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = name
  link.click()
  setTimeout(()=>URL.revokeObjectURL(link.href), 30000)
}
