<template>
  <n-card title="漏扫记录">
    <template #header-extra>
      <n-space>
        <n-button type="primary" @click="openImport">导入</n-button>
        <n-button :loading="exporting" :disabled="busy" @click="download">导出</n-button>
      </n-space>
    </template>
    <n-data-table :columns="columns" :data="rows" :loading="busy" :row-key="row=>row.id"
      :scroll-x="columns.reduce((sum,col)=>sum+col.width,0)" :single-line="false" />
    <div class="pager">
      <span>共 {{ total }} 条</span>
      <n-pagination :page="page" :page-size="20" :item-count="total" :disabled="busy" @update:page="load"/>
    </div>
  </n-card>
  <n-modal v-model:show="visible" preset="card" title="导入漏扫记录" style="width:min(460px,94vw)"
    :mask-closable="!saving" :closable="!saving" :close-on-esc="!saving">
    <n-space vertical :size="14">
      <input type="file" accept=".xls,.xlsx,.xlsm" :disabled="saving" @change="selectFile"/>
      <div class="batch">
        <div>漏扫月份（必填）
          <n-date-picker v-model:formatted-value="month" type="month" format="yyyy年MM月"
            value-format="yyyy-MM" placeholder="请选择年月" :disabled="saving" clearable/>
        </div>
        <div>漏扫类型（必填）
          <n-radio-group v-model:value="scanType" :disabled="saving" name="scan-type">
            <n-radio-button value="内网">内网</n-radio-button>
            <n-radio-button value="外网">外网</n-radio-button>
          </n-radio-group>
        </div>
      </div>
      <label>工作表名（选填）
        <n-input v-model:value="sheet" :disabled="saving" placeholder="留空读取第一张工作表" clearable/>
      </label>
      <n-text depth="3">支持 .xls、.xlsx、.xlsm，最大 20 MB。填写后须与 Excel 底部标签完全一致，找不到将取消导入。整批记录使用所选月份和类型，追加到现有记录。</n-text>
      <n-alert v-if="error" type="error">{{ error }}</n-alert>
      <n-space justify="end">
        <n-button :disabled="saving" @click="visible=false">取消</n-button>
        <n-button type="primary" :disabled="!file || !month || !scanType" :loading="saving" @click="upload">确认导入</n-button>
      </n-space>
    </n-space>
  </n-modal>
</template>

<script setup>
import { onMounted, ref } from 'vue'
import { NAlert, NButton, NCard, NDataTable, NDatePicker, NRadioButton, NRadioGroup, NInput, NModal, NPagination, NSpace, NText, useMessage } from 'naive-ui'
import { scanRecords, importScanRecords, exportScanRecords } from '../api'

const message = useMessage()
const page = ref(1), total = ref(0), rows = ref([]), columns = ref([])
const busy = ref(false), exporting = ref(false), visible = ref(false), saving = ref(false)
const month = ref(null), scanType = ref(null)
const file = ref(null), sheet = ref(''), error = ref('')

async function load(target) {
  busy.value = true
  try {
    const data = await scanRecords(target)
    columns.value = data.headers.map(title => ({
      key: title, title, fixed: ['漏扫月份', '漏扫类型', '#'].includes(title) ? 'left' : undefined,
      width: title === '#' ? 64 : title === '漏扫月份' ? 110 : title === '漏扫类型' ? 96 : ['Finding Name','Description','Recommendation','Plugin Output','Affected Hosts'].includes(title) ? 320 : 190,
      ellipsis: { tooltip: { style: 'max-width:min(660px,80vw);max-height:55vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere' } }
    }))
    rows.value = data.items
    total.value = data.total
    page.value = target
  } catch {
    message.error('读取漏扫记录失败，请刷新页面')
  } finally {
    busy.value = false
  }
}
function openImport() {
  month.value = scanType.value = null
  file.value = null
  sheet.value = error.value = ''
  visible.value = true
}
function selectFile(event) {
  file.value = event.target.files[0]
  error.value = ''
}
async function upload() {
  const form = new FormData()
  form.append('file', file.value)
  form.append('scan_month', month.value)
  form.append('scan_type', scanType.value)
  form.append('sheet_name', sheet.value)
  saving.value = true
  try {
    const result = await importScanRecords(form)
    visible.value = false
    message.success('已从「' + result.sheet + '」导入 ' + result.count + ' 条记录')
    await load(1)
  } catch (e) {
    const detail = e.response?.data?.detail
    error.value = Array.isArray(detail) ? '请选择有效的漏扫月份和漏扫类型' : detail || '未收到导入结果，请刷新核对后再试'
  } finally {
    saving.value = false
  }
}
async function download() {
  exporting.value = true
  try {
    const link = document.createElement('a')
    link.href = URL.createObjectURL(await exportScanRecords())
    link.download = '漏扫记录.xlsx'
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href), 10000)
  } catch {
    message.error('导出失败，请稍后重试')
  } finally {
    exporting.value = false
  }
}
onMounted(() => load(1))
</script>

<style scoped>
.batch { display:flex; gap:18px; flex-wrap:wrap }
.batch > div { display:grid; gap:6px }
.pager { display:flex; justify-content:space-between; align-items:center; margin-top:16px; flex-wrap:wrap; gap:10px }
input { max-width:100% }
</style>
