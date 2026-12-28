<template>
  <div>
    <n-space vertical :size="16">
      <n-text depth="3">按 Scan Date 归档。这里只记录历史导入和已确认下发的清单，下方内外网选项仅用于查询和导出。点击 ID 可查看详情。</n-text>
      <n-space align="center">
        <n-radio-group v-model:value="scope" :disabled="busy" @update:value="v=>reload(v,month)">
          <n-radio-button value="内网">内网</n-radio-button><n-radio-button value="外网">外网</n-radio-button>
        </n-radio-group>
        <n-date-picker type="month" clearable placeholder="全部月份" value-format="yyyy-MM" :formatted-value="month"
          :disabled="busy" @update:formatted-value="v=>reload(scope,v)" />
        <n-button type="primary" :disabled="busy" @click="open">导入历史记录</n-button>
        <n-button :disabled="busy||!total" @click="download('xlsx')">导出 Excel</n-button>
        <n-button :disabled="busy||!total" @click="download('csv')">导出 CSV</n-button>
      </n-space>
    </n-space>
    <ScanTable history :headers="headers" @details="showSource" :rows="rows" :total="total" :page="page" :size="size" :busy="busy" @change="load" />
  </div>
  <n-modal v-model:show="visible" preset="card" title="导入历史漏扫记录" style="width:min(560px,94vw)" :mask-closable="!busy" :closable="!busy">
    <n-space vertical :size="16">
      <n-alert type="info">同一文件可混合内外网和多个月份。按 Affected Hosts 逐行判断，私网 IP 归内网，公网 IP 和域名归外网。历史库按 IP 或域名、端口和 CVE 判重，跨月份、跨内外网跳过重复项，不覆盖原记录。</n-alert>
      <n-text>支持 Excel 和 CSV，最大 20 MB。必填表头为 Scan Date、CVE、Finding Name、Affected Hosts、Port。Port 列可留空，历史去重时只与空端口匹配。无 CVE 时按漏洞名称匹配。日期按年月保存。仅含月日（如 12/14）时请指定年份，英文月份加两位数字时，请选择下方格式。</n-text>
      <n-checkbox v-model:checked="singleMonth" :disabled="busy">整份文件统一指定月份（忽略 Scan Date 的值）</n-checkbox>
      <n-date-picker v-if="singleMonth" type="month" v-model:formatted-value="fixedMonth" value-format="yyyy-MM"
        placeholder="请选择整份文件的漏扫月份" :disabled="busy"/>
      <template v-else>
        <n-radio-group v-model:value="format" :disabled="busy" name="history-date-format">
          <n-radio-button value="day">Nov-24 表示 11 月 24 日</n-radio-button>
          <n-radio-button value="year">Nov-24 表示 2024 年 11 月</n-radio-button>
        </n-radio-group>
        <n-date-picker v-if="format==='day'" v-model:formatted-value="year" type="year" value-format="yyyy" format="yyyy年"
        placeholder="仅有月日时选择所属年份" clearable :disabled="busy"/>
        <n-text depth="3" v-if="format==='year'">按每行的两位年份归档，例如 Nov-24 → 2024-11，Jan-25 → 2025-01。</n-text>
        <n-text depth="3" v-else-if="year">例如 Nov-24 → {{ year }}-11。</n-text>
      </template>
      <input type="file" accept=".xls,.xlsx,.xlsm,.csv" :disabled="busy" @change="file=$event.target.files[0]" />
      <n-input v-if="!file?.name.toLowerCase().endsWith('.csv')" v-model:value="sheet" placeholder="工作表名（留空读取第一张表）" :disabled="busy"/>
      <n-alert v-if="importError" type="error">{{ importError }}</n-alert>
      <n-button type="primary" :disabled="!file || (singleMonth && !fixedMonth)" :loading="busy" @click="upload">确认导入历史库</n-button>
    </n-space>
  </n-modal>
  <n-modal v-model:show="showDetail" preset="card" title="历史漏扫详情" style="width:min(800px,94vw)">
    <div style="max-height:65vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere">
      <b>最近 3 次备注修改（北京时间）</b>
      <p v-if="!detail.fix_history?.length">暂无修改记录</p>
      <p v-for="(entry,index) in detail.fix_history" :key="index" style="white-space:pre-wrap">{{ entry.time }}　{{ entry.content || '（已清空）' }}</p>
      <p v-for="key in headers" :key="key"><b>{{ key }}</b>　<ScanDeadline v-if="key==='SLA截止时间'" :value="detail[key]"/><template v-else>{{ detail[key] || '—' }}</template></p>
    </div>
  </n-modal>
</template>
<script setup>
const emit = defineEmits(['changed'])
import { ref,onMounted } from 'vue'
import { NCheckbox,NSpace,NText,NRadioGroup,NRadioButton,NDatePicker,NButton,NModal,NInput,NAlert,useMessage } from 'naive-ui'
import { saveScanFile, ScanDeadline } from './scanColumns'
import { scanHistory,importHistory,exportScanHistory } from '../api'
import ScanTable from './ScanTable.vue'
const message=useMessage(),headers=ref([])
const detail=ref({}),showDetail=ref(false)
function showSource(row) {
  detail.value=row
  showDetail.value=true
}
async function download(fmt) {
  busy.value=true
  try {
    const blob=await exportScanHistory({scan_type:scope.value,month:month.value||'',fmt})
    saveScanFile(blob,scope.value+'_'+(month.value||'全部月份')+'_历史漏扫记录.'+fmt)
  } catch { message.error('导出历史记录失败') }
  finally { busy.value=false }
}
const format=ref('year'),year=ref(null),singleMonth=ref(false),fixedMonth=ref(null),importError=ref('')
const scope=ref('外网'),month=ref(null),busy=ref(false),visible=ref(false),file=ref(null),sheet=ref('')
const rows=ref([]),page=ref(1),size=ref(20),total=ref(0)
async function load(p=1,s=size.value) {
  busy.value=true
  try {
    const res=await scanHistory({scan_type:scope.value,month:month.value||'',page:p,page_size:s})
    headers.value=res.headers.filter(key=>key!=='SLA时限')
    rows.value=res.items
    total.value=res.total
    page.value=p
    size.value=s
  } catch(e) {
    rows.value=[]
    total.value=0
    message.error(e.response?.data?.detail||'读取失败')
  } finally { busy.value=false }
}
function reload(type,date) {
  scope.value=type
  month.value=date
  load()
}
function open() {
  format.value='year'
  singleMonth.value=false
  fixedMonth.value=null
  importError.value=''
  year.value=null
  sheet.value=''
  file.value=null
  visible.value=true
}
async function upload() {
  const form=new FormData()
  form.append('file',file.value)
  form.append('sheet_name',sheet.value)
  importError.value=''
  if(singleMonth.value) form.append('fixed_month',fixedMonth.value)
  else if(format.value==='year') form.append('month_year','true')
  else if(year.value) form.append('scan_year',year.value)
  busy.value=true
  try {
    const res=await importHistory(form)
    if (res.count) emit('changed')
    const counts = res.counts
    message.success('内网新增 '+counts['内网']+' 条，外网新增 '+counts['外网']+' 条，跳过重复 '+res.skipped+' 条')
    if (res.count && !counts[scope.value]) scope.value=counts['内网'] ? '内网' : '外网'
    visible.value=false
    month.value=null
    await load()
  } catch(e) { importError.value=e.response?.data?.detail||'导入失败' }
  finally { busy.value=false }
}
onMounted(()=>load())
</script>

