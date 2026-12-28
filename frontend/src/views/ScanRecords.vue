<template>
  <n-card title="漏扫记录">
    <template #header-extra>
      <n-space>
        <n-button :disabled="busy || deleting" @click="openResults">去重结果</n-button>
        <n-button @click="historyOpen=true">历史漏扫记录</n-button>
        <n-button type="error" :disabled="busy || !selected.length" :loading="deleting" @click="removeSelected">批量删除（{{ selected.length }}）</n-button>
        <n-button type="primary" :disabled="busy || deleting" @click="openImport">导入</n-button>
        <n-button :loading="exporting" :disabled="busy || deleting" @click="download('xlsx')">导出原始 Excel</n-button>
        <n-button :disabled="busy || deleting || exporting" @click="download('csv')">导出原始 CSV</n-button>
      </n-space>
    </template>
    <n-space align="center" style="margin-bottom:14px">
      <n-date-picker type="month" clearable value-format="yyyy-MM" placeholder="全部月份"
        :formatted-value="filters.month" :disabled="busy || deleting" @update:formatted-value="v=>filterBy('month',v)" />
      <n-select style="width:145px" clearable placeholder="全部类型" :value="filters.scan_type"
        :options="types" :disabled="busy || deleting" @update:value="v=>filterBy('scan_type',v)" />
      <n-select style="width:155px" clearable placeholder="全部来源" :value="filters.source"
        :options="sources" :disabled="busy || deleting" @update:value="v=>filterBy('source',v)" />
      <n-button :disabled="busy || deleting" @click="resetFilters">重置</n-button>
    </n-space>
    <div class="pager">
      <span>共 {{ total }} 条，第 {{ page }} / {{ Math.max(1, Math.ceil(total / pageSize)) }} 页 · 点击日期查看详情，批量删除仅限普通导入</span>
      <n-pagination :page="page" :page-size="pageSize" :item-count="total" :disabled="busy || deleting"
        :page-sizes="[20, 50, 100, 200, 500]" show-size-picker show-quick-jumper
        @update:page="load" @update:page-size="size => load(1, size)" />
    </div>
    <n-data-table ref="table" virtual-scroll :max-height="560" allow-checking-not-loaded :columns="columns" :data="rows" :loading="busy || deleting" :row-key="row=>row.id"
      :checked-row-keys="selected" @update:checked-row-keys="updateSelection"
      :scroll-x="columns.reduce((sum,col)=>sum+col.width,0)" :single-line="false" />
  </n-card>
  <n-modal v-model:show="resultsOpen" @after-leave="initialResult=null" preset="card" title="去重结果" style="width:min(1500px,96vw)">
    <ScanDedup @changed="resetFilters" :options="scope" :initial="initialResult" />
  </n-modal>
  <n-modal v-model:show="historyOpen" preset="card" title="历史漏扫记录" style="width:min(1500px,96vw)">
    <ScanHistory @changed="resetFilters" />
  </n-modal>
  <n-modal v-model:show="detailOpen" preset="card" title="原始漏扫详情" style="width:min(860px,94vw)">
    <div style="max-height:68vh;overflow:auto;overflow-wrap:anywhere;white-space:pre-wrap">
      <p v-for="(value,key) in details" :key="key"><b>{{ key }}</b>　{{ value || '—' }}</p>
    </div>
  </n-modal>
  <n-modal v-model:show="visible" preset="card" title="导入漏扫记录" style="width:min(460px,94vw)"
    :mask-closable="!saving" :closable="!saving" :close-on-esc="!saving">
    <n-space vertical :size="14">
      <input type="file" accept=".xls,.xlsx,.xlsm,.csv" :disabled="saving" @change="selectFile"/>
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
      <label>漏洞等级 Severity（选填）
        <n-input v-model:value="severity" :disabled="saving" placeholder="例如 High，留空导入全部等级" clearable/>
      </label>
      <n-text depth="3">输入一个等级，与 Severity 列完整匹配，忽略大小写和首尾空格。</n-text>
      <label v-if="!isCsv">工作表名（选填）
        <n-input v-model:value="sheet" :disabled="saving" placeholder="留空读取第一张工作表" clearable/>
      </label>
      <n-text depth="3">导入后自动对当月同一内外网类型的全部记录去重，保留原始数据。支持 Excel 和 CSV，最大 20 MB。可使用 Nessus 或历史表头。Scan Date 只保存年月。只有月日时使用所选年份，月份须与所选月份一致。日期为空时使用所选年月。</n-text>
      <n-alert v-if="error" type="error">{{ error }}</n-alert>
      <n-space justify="end">
        <n-button :disabled="saving" @click="visible=false">取消</n-button>
        <n-button type="primary" :disabled="!file || !month || !scanType" :loading="saving" @click="upload">确认导入</n-button>
      </n-space>
    </n-space>
  </n-modal>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import ScanDedup from './ScanDedup.vue'
import ScanHistory from './ScanHistory.vue'
import { scanColumns, saveScanFile } from './scanColumns'
import { NAlert, NSelect, NButton, NCard, NDataTable, NDatePicker, NRadioButton, NRadioGroup, NInput, NModal, NPagination, NSpace, NText, useMessage } from 'naive-ui'
import { scanRecords, importScanRecords, exportScanRecords, deleteScanRecords } from '../api'

const message = useMessage()
const historyOpen = ref(useRoute().query.history === '1')
const resultsOpen = ref(false), initialResult = ref(null), scope = ref(null)
function openResults() {
  initialResult.value = null
  const latest = rows.value.find(row=>row['数据来源']==='普通导入')?.details
  if (!scope.value && latest) scope.value = {month:latest['漏扫月份'], scan_type:latest['漏扫类型']}
  resultsOpen.value = true
}
const detailOpen = ref(false), details = ref({})
const isCsv = computed(()=>file.value?.name.toLowerCase().endsWith('.csv'))
const selected = ref([]), deleting = ref(false), severity = ref('')

const types = ['内网','外网'].map(value=>({label:value,value}))
const sources = ['普通导入','历史导入','确认下发'].map(value=>({label:value,value}))
const filters = ref({})
function filterBy(key,value) {
  filters.value[key] = value
  selected.value = []
  return load(1)
}
function resetFilters() {
  filters.value = {}
  selected.value = []
  return load(1)
}

function updateSelection(keys) {
  keys = keys.filter(Number.isInteger)
  if (keys.length > 500) return message.warning('每次最多选择 500 条记录')
  selected.value = keys
}

async function removeSelected() {
  const ids = [...selected.value]
  if (!ids.length || deleting.value) return
  if (!window.confirm('确认删除已勾选的 ' + ids.length + ' 条漏扫记录？包括其他页已勾选的记录，删除后无法恢复。')) return
  deleting.value = true
  try {
    const result = await deleteScanRecords(ids)
    selected.value = []
    message.success('已删除 ' + result.deleted + ' 条漏扫记录')
    await load(Math.min(page.value, Math.max(1, Math.ceil((total.value - result.deleted) / pageSize.value))))
  } catch (e) {
    message.error(e.response?.data?.detail || '未能确认删除结果，请刷新核对')
    selected.value = []
    await load(1)
  } finally {
    deleting.value = false
  }
}

const table = ref(null)
const page = ref(1), pageSize = ref(500), total = ref(0), rows = ref([]), columns = ref([])
const busy = ref(false), exporting = ref(false), visible = ref(false), saving = ref(false)
const month = ref(null), scanType = ref(null)
const file = ref(null), sheet = ref(''), error = ref('')

async function load(target, size = pageSize.value) {
  busy.value = true
  try {
    const data = await scanRecords(target, size, filters.value)
    columns.value = scanColumns(data.headers, row => {
      details.value = row.details
      detailOpen.value = true
    })
    columns.value.unshift({ type: 'selection', fixed: 'left', width: 44, disabled: row=>row['数据来源']!=='普通导入' })
    rows.value = data.items
    total.value = data.total
    pageSize.value = size
    page.value = target
    table.value?.scrollTo({ top: 0 })
  } catch {
    message.error('读取漏扫记录失败，请刷新页面')
  } finally {
    busy.value = false
  }
}
function openImport() {
  month.value = scanType.value = null
  file.value = null
  severity.value = sheet.value = error.value = ''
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
  form.append('sheet_name', sheet.value || '')
  form.append('severity', (severity.value || '').trim())
  saving.value = true
  try {
    const result = await importScanRecords(form)
    visible.value = false
    selected.value = []
    scope.value = result.options
    initialResult.value = result.dedup
    resultsOpen.value = true
    message.success('已从「' + result.sheet + '」导入 ' + result.count + ' 条，按等级跳过 ' + result.skipped + ' 条')
    await resetFilters()
  } catch (e) {
    const detail = e.response?.data?.detail
    error.value = Array.isArray(detail) ? '请选择有效的漏扫月份和漏扫类型' : detail || '未收到导入结果，请刷新核对后再试'
  } finally {
    saving.value = false
  }
}
async function download(fmt) {
  exporting.value = true
  try {
    saveScanFile(await exportScanRecords(fmt), '漏扫记录.' + fmt)
  } catch {
    message.error('导出失败，请稍后重试')
  } finally {
    exporting.value = false
  }
}
const showResultsOnLoad = useRoute().query.dedup === '1'
onMounted(async () => {
  await load(1)
  if (showResultsOnLoad) openResults()
})
</script>

<style scoped>
.batch { display:flex; gap:18px; flex-wrap:wrap }
.batch > div { display:grid; gap:6px }
.pager { display:flex; justify-content:space-between; align-items:center; margin-bottom:16px; flex-wrap:wrap; gap:10px }
input { max-width:100% }
</style>
