import { h, ref, watch } from 'vue'
import { NButton } from 'naive-ui'

export const ScanDeadline = {
  props: { value: String },
  setup(props) {
    const overdue = ref(false)
    watch(() => props.value, (value, _, onCleanup) => {
      const deadline = /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(value)
        ? Date.parse(value.replace(' ', 'T') + '+08:00') : NaN
      let timer
      function check() {
        const remaining = deadline - Date.now()
        overdue.value = remaining < 0
        if (remaining >= 0) timer = setTimeout(check, Math.min(remaining + 1, 2147483647))
      }
      check()
      onCleanup(() => clearTimeout(timer))
    }, { immediate: true })
    return () => h('span', overdue.value
      ? { style: { color: '#d03050', fontWeight: 600 }, title: '已超期' }
      : null, props.value || '—')
  }
}

export function scanColumns(headers, showDetails) {
  return headers.map(key => ({
    title: key, key, resizable:true, minWidth:60,
    width: key === 'ID' ? 90 : key === '漏扫类型' ? 110 : ['Finding Name','Raw Scan Result','Advice','Affected Hosts'].includes(key) ? 300 :
      ['Port','Severity'].includes(key) ? 100 : key === 'Scan Date' ? 135 : 175,
    fixed: key === 'ID' ? 'left' : undefined,
    ...(key === 'ID' ? {
      render: row => h(NButton, { text:true, type:'primary', onClick:()=>showDetails(row) },
        { default:()=>row[key] || '详情' })
    } : key === 'SLA截止时间' ? {
      width: 195, ellipsis: true, render: row => h(ScanDeadline, { value: row[key] })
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
