<template>
  <n-card title="历史漏扫记录">
    <n-space vertical :size="16">
      <n-text depth="3">按 Scan Date 归档。这里只记录历史导入和已确认下发的清单，内外网分别匹配。</n-text>
      <n-space align="center">
        <n-radio-group v-model:value="scope" :disabled="busy" @update:value="v=>reload(v,month)">
          <n-radio-button value="内网">内网</n-radio-button><n-radio-button value="外网">外网</n-radio-button>
        </n-radio-group>
        <n-date-picker type="month" clearable placeholder="全部月份" value-format="yyyy-MM" :formatted-value="month"
          :disabled="busy" @update:formatted-value="v=>reload(scope,v)" />
        <n-button type="primary" :disabled="busy" @click="open">导入历史 Excel</n-button>
      </n-space>
    </n-space>
    <ScanTable history :rows="rows" :total="total" :page="page" :size="size" :busy="busy" @change="load" />
  </n-card>
  <n-modal v-model:show="visible" preset="card" title="导入历史漏扫记录" style="width:min(560px,94vw)" :mask-closable="!busy" :closable="!busy">
    <n-space vertical :size="16">
      <n-alert type="info">本次导入归入「{{ scope }}」。一个文件可包含多个月份。相同月份、主机、端口和漏洞的重复记录会跳过。</n-alert>
      <n-text>必填表头为 Scan Date、CVE、Finding Name、Affected Hosts、Port。无 CVE 时按漏洞名称匹配。日期使用 YYYY-MM 或 YYYY-MM-DD。</n-text>
      <input type="file" accept=".xls,.xlsx,.xlsm" :disabled="busy" @change="file=$event.target.files[0]" />
      <n-input v-model:value="sheet" placeholder="工作表名（留空读取第一张表）" :disabled="busy"/>
      <n-button type="primary" :disabled="!file" :loading="busy" @click="upload">确认导入{{ scope }}历史库</n-button>
    </n-space>
  </n-modal>
</template>
<script setup>
import { ref,onMounted } from 'vue'
import { NCard,NSpace,NText,NRadioGroup,NRadioButton,NDatePicker,NButton,NModal,NInput,NAlert,useMessage } from 'naive-ui'
import { scanHistory,importHistory } from '../api'
import ScanTable from './ScanTable.vue'
const message=useMessage()
const scope=ref('外网'),month=ref(null),busy=ref(false),visible=ref(false),file=ref(null),sheet=ref('')
const rows=ref([]),page=ref(1),size=ref(50),total=ref(0)
async function load(p=1,s=size.value) {
  busy.value=true
  try {
    const res=await scanHistory({scan_type:scope.value,month:month.value||'',page:p,page_size:s})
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
  sheet.value=''
  file.value=null
  visible.value=true
}
async function upload() {
  const form=new FormData()
  form.append('file',file.value)
  form.append('sheet_name',sheet.value)
  form.append('scan_type',scope.value)
  busy.value=true
  try {
    const res=await importHistory(form)
    message.success('新增 '+res.count+' 条，跳过重复 '+res.skipped+' 条')
    visible.value=false
    month.value=null
    await load()
  } catch(e) { message.error(e.response?.data?.detail||'导入失败') }
  finally { busy.value=false }
}
onMounted(()=>load())
</script>
