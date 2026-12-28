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
      <n-input v-model:value="keyword" clearable placeholder="输入任意字符串搜索" style="width:260px"
        :disabled="busy || deleting" @keyup.enter="search" @clear="filterBy('q','')" />
      <n-button type="primary" :disabled="busy || deleting" @click="search">查询</n-button>
      <n-button :disabled="busy || deleting" @click="resetFilters">重置</n-button>
    </n-space>
    <div class="pager">
      <span>共 {{ total }} 条，第 {{ page }} / {{ Math.max(1, Math.ceil(total / pageSize)) }} 页 · 点击 ID 查看详情</span>
      <n-pagination :page="page" :page-size="pageSize" :item-count="total" :disabled="busy || deleting"
        :page-sizes="[20, 50, 100, 200, 500]" show-size-picker show-quick-jumper
        @update:page="load" @update:page-size="size => load(1, size)" />
    </div>
    <n-data-table ref="table" class="scan-grid" @unstable-column-resize="resizeColumn" virtual-scroll :max-height="560" allow-checking-not-loaded :columns="columns" :data="rows" :loading="busy || deleting" :row-key="row=>row.ID"
      :checked-row-keys="selected.map(item=>item.uid)" @update:checked-row-keys="updateSelection"
      :scroll-x="columns.reduce((sum,col)=>sum+col.width,0)" :single-line="false" />
  </n-card>
  <n-modal v-model:show="resultsOpen" @after-leave="initialResult=null" preset="card" title="去重结果" style="width:min(1500px,96vw)">
    <ScanDedup @changed="resetFilters" :options="scope" :initial="initialResult" />
  </n-modal>
  <n-modal v-model:show="historyOpen" preset="card" title="历史漏扫记录" style="width:min(1500px,96vw)">
    <ScanHistory @changed="resetFilters" />
  </n-modal>
  <n-modal v-model:show="editing" preset="card" :title="'编辑漏扫记录 #'+current?.ID"
    style="width:min(820px,94vw)" :mask-closable="!saving" :closable="!saving" :close-on-esc="!saving">
    <div class="edit-fields">
      <label v-for="key in Object.keys(draft)" :key="key" :class="{wide:longFields.includes(key)}">
        {{ key === 'Fix' ? '备注（Fix）' : key }}
        <n-date-picker v-if="key==='Scan Date'" type="month" value-format="yyyy-MM" v-model:formatted-value="draft[key]" />
        <n-select v-else-if="key==='漏扫类型'" v-model:value="draft[key]" :options="types" :disabled="autoScope"/>
        <n-input v-else-if="key==='Fix Date'" :value="draft[key]" readonly placeholder="随备注修改自动更新" />
        <n-input v-else v-model:value="draft[key]" :type="longFields.includes(key)?'textarea':'text'"
          :autosize="{minRows:2,maxRows:5}" :placeholder="key==='Port'?'单个端口，0 视为空白':'可留空'" />
      </label>
    </div>
    <n-text v-if="autoScope" depth="3">历史导入记录保存时按 Affected Hosts 自动重判内外网。</n-text>
    <n-space justify="end" style="margin-top:16px">
      <n-button :disabled="saving" @click="editing=false">取消</n-button>
      <n-button type="primary" :loading="saving" @click="saveEdit">保存</n-button>
    </n-space>
  </n-modal>
  <n-modal v-model:show="detailOpen" preset="card" title="原始漏扫详情" style="width:min(860px,94vw)">
    <div style="max-height:68vh;overflow:auto;overflow-wrap:anywhere;white-space:pre-wrap">
      <section class="fix-history">
        <b>最近 3 次备注修改（北京时间）</b>
        <p v-if="!fixHistory.length">暂无修改记录</p>
        <p v-for="(entry,index) in fixHistory" :key="index"><time>{{ entry.time }}</time>　{{ entry.content || '（已清空）' }}</p>
      </section>
      <p v-for="(value,key) in details" :key="key"><b>{{ key === 'Fix' ? '备注（Fix）' : key }}</b>　<ScanDeadline v-if="key==='SLA截止时间'" :value="value"/><template v-else>{{ value || '—' }}</template></p>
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
      <n-text depth="3">普通记录按 IP 或域名、端口和 CVE 判重，无 CVE 时使用漏洞名称。跨月份、跨内外网跳过重复项，不覆盖原记录。支持 Excel 和 CSV，最大 20 MB。可使用 Nessus 或历史表头。Scan Date 只保存年月。只有月日时使用所选年份，月份须与所选月份一致。日期为空时使用所选年月。</n-text>
      <n-alert v-if="error" type="error">{{ error }}</n-alert>
      <n-space justify="end">
        <n-button :disabled="saving" @click="visible=false">取消</n-button>
        <n-button type="primary" :disabled="!file || !month || !scanType" :loading="saving" @click="upload">确认导入</n-button>
      </n-space>
    </n-space>
  </n-modal>
</template>

<script setup>
import { h, computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import ScanDedup from './ScanDedup.vue'
import ScanHistory from './ScanHistory.vue'
import { scanColumns, saveScanFile, ScanDeadline } from './scanColumns'
import { NAlert, NSelect, NButton, NCard, NDataTable, NDatePicker, NRadioButton, NRadioGroup, NInput, NModal, NPagination, NSpace, NText, useMessage } from 'naive-ui'
import { editScanFix, editScanRecord, removeScanRecord, scanRecords, importScanRecords, exportScanRecords, deleteScanFindings } from '../api'

const message = useMessage()
const historyOpen = ref(useRoute().query.history === '1')
const resultsOpen = ref(false), initialResult = ref(null), scope = ref(null)
function openResults() {
  initialResult.value = null
  const latest = rows.value.find(row=>!row.archived)?.details
  if (!scope.value && latest) scope.value = {month:latest['漏扫月份'], scan_type:latest['漏扫类型']}
  resultsOpen.value = true
}
const detailOpen = ref(false), details = ref({})
const isCsv = computed(()=>file.value?.name.toLowerCase().endsWith('.csv'))
const selected = ref([]), deleting = ref(false), severity = ref('')

const types = ['内网','外网'].map(value=>({label:value,value}))
const keyword = ref('')
function search() { filterBy('q',keyword.value || '') }
const filters = ref({})
function filterBy(key,value) {
  filters.value[key] = value
  selected.value = []
  return load(1)
}
function resetFilters() {
  keyword.value = ''
  filters.value = {}
  selected.value = []
  return load(1)
}

function updateSelection(keys) {
  keys = keys.filter(Number.isInteger)
  if (keys.length > 500) return message.warning('每次最多选择 500 条记录')
  const items = new Map(selected.value.map(item => [item.uid, item]))
  for (const { ID: uid, revision, archived } of rows.value) {
    if (!items.has(uid)) items.set(uid, { uid, revision, archived })
  }
  selected.value = keys.map(uid => items.get(uid)).filter(Boolean)
}

async function removeSelected() {
  const items = selected.value.map(({uid, revision}) => ({uid, revision}))
  if (!items.length || deleting.value) return
  const historyCount = selected.value.filter(item => item.archived).length
  const warning = historyCount ? '其中历史记录 ' + historyCount + ' 条，删除会影响后续去重。' : ''
  if (!window.confirm('确认删除已勾选的 ' + items.length + ' 条漏扫记录？' + warning + '包括其他页已勾选的记录，删除后无法恢复。')) return
  deleting.value = true
  try {
    const result = await deleteScanFindings(items)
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
const page = ref(1), pageSize = ref(20), total = ref(0), rows = ref([]), columns = ref([])
const busy = ref(false), exporting = ref(false), visible = ref(false), saving = ref(false)
const month = ref(null), scanType = ref(null)
const file = ref(null), sheet = ref(''), error = ref('')

const current=ref(null), editing=ref(false), draft=ref({}), headers=ref([])
const autoScope=computed(()=>current.value?.archived && current.value?.details['来源']!=='确认下发')
const longFields=['Finding Name','Raw Scan Result','Advice','Fix']
const widths = {}
function resizeColumn(_, width, column) {
  widths[column.key] = width
  column.width = width
}
const fixHistory = ref([]), fixId = ref(null), fixText = ref(''), fixSaving = ref(false)
async function saveFix(row) {
  if (fixSaving.value) return
  if (fixText.value === (row.Fix || '')) {
    fixId.value = null
    return
  }
  fixSaving.value = true
  try {
    const result = await editScanFix(row.ID, {revision:row.revision, content:fixText.value})
    Object.assign(row, result)
    Object.assign(row.details, {Fix:result.Fix, 'Fix Date':result['Fix Date']})
    const item = selected.value.find(item => item.uid === row.ID)
    if (item) item.revision = result.revision
    fixId.value = null
    message.success('备注已保存')
  } catch (error) {
    message.error(error.response?.data?.detail || '备注保存失败，请重试')
  } finally {
    fixSaving.value = false
  }
}
function renderFix(row) {
  if (fixId.value !== row.ID) {
    return h('button', {class:'fix-link', type:'button', title:row.Fix || '添加备注',
      disabled:fixSaving.value || deleting.value, onClick:()=>{
        fixId.value = row.ID
        fixText.value = row.Fix || ''
      }}, row.Fix || '＋ 添加备注')
  }
  return h('div', {class:'fix-editor'}, [
    h(NInput, {value:fixText.value, type:'textarea', rows:1, size:'small', autofocus:true,
      disabled:fixSaving.value, placeholder:'输入备注', 'onUpdate:value':v=>fixText.value=v,
      onKeydown:e=>{
        if (e.key === 'Escape') fixId.value = null
        if (e.key === 'Enter' && !e.isComposing && !e.shiftKey) {
          e.preventDefault()
          saveFix(row)
        }
      }}),
    h(NButton, {size:'tiny',type:'primary',loading:fixSaving.value,onClick:()=>saveFix(row)}, {default:()=>'保存'}),
    h(NButton, {size:'tiny',disabled:fixSaving.value,onClick:()=>fixId.value=null}, {default:()=>'取消'})
  ])
}
function startEdit(row) {
  current.value=row
  draft.value=Object.fromEntries(headers.value.filter(k=>k!=='ID').map(k=>[k,row[k]??'']))
  editing.value=true
}
async function saveEdit() {
  saving.value=true
  try {
    const {漏扫类型:scan_type,...fields}=draft.value
    await editScanRecord(current.value.ID,{fields,scan_type,revision:current.value.revision})
    editing.value=false
    selected.value=[]
    message.success('记录已更新')
    await load(page.value)
  } catch(e) {
    const detail=e.response?.data?.detail
    message.error(typeof detail==='string'?detail:'保存失败，请检查输入')
  } finally { saving.value=false }
}
async function removeOne(row) {
  const warning=row.archived?'删除这条历史记录会影响后续去重。':''
  if(!window.confirm('确认删除 ID '+row.ID+'（'+row['Scan Date']+' · '+row['Affected Hosts']+'）？'+warning+'此操作无法撤销。')) return
  deleting.value=true
  try {
    await removeScanRecord(row.ID,row.revision)
    selected.value=selected.value.filter(item=>item.uid!==row.ID)
    message.success('已删除记录 #'+row.ID)
    await load(page.value)
  } catch(e) { message.error(e.response?.data?.detail||'删除失败，请刷新列表') }
  finally { deleting.value=false }
}
function actions(row) {
  const button=(label,type,action)=>h(NButton,{text:true,type,disabled:busy.value||deleting.value,onClick:()=>action(row)}, {default:()=>label})
  return h(NSpace,{wrap:false},{default:()=>[button('编辑','primary',startEdit),button('删除','error',removeOne)]})
}
async function load(target, size = pageSize.value) {
  busy.value = true
  try {
    const data = await scanRecords(target, size, filters.value)
    if(target>1 && !data.items.length) return await load(Math.max(1,Math.ceil(data.total/size)),size)
    headers.value=data.headers
    const displayHeaders = data.headers.flatMap(key =>
      key === '通知日' ? [key, 'SLA截止时间'] : [key])
    columns.value = scanColumns(displayHeaders, row => {
      fixHistory.value = row.fix_history || []
      const { SLA时限: omitted, ...visibleDetails } = row.details
      details.value = visibleDetails
      detailOpen.value = true
    })
    fixId.value = null
    for (const col of columns.value) {
      if (col.key === 'Fix') Object.assign(col, {
        title:'备注（Fix）', width:320, minWidth:220, ellipsis:false, render:renderFix
      })
      if (col.key === 'Fix Date') col.width = 195
      col.width = widths[col.key] || col.width
    }
    columns.value.unshift({type:'selection',fixed:'left',width:44})
    columns.value.push({key:'actions',title:'操作',fixed:'right',width:120,render:actions})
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
    message.success('已从「' + result.sheet + '」导入 ' + result.count + ' 条，按等级跳过 ' + result.skipped + ' 条，跳过重复 ' + (result.duplicates || 0) + ' 条')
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
.scan-grid :deep(.fix-link) {
  display:block; width:100%; text-align:left; white-space:nowrap; text-overflow:ellipsis;
  overflow:hidden; cursor:pointer; color:var(--n-primary-color, #18a058);
  background:none; border:0; padding:0; font:inherit;
}
.scan-grid :deep(.fix-editor) { display:flex; align-items:center; gap:6px }
.scan-grid :deep(.fix-editor .n-input) { min-width:0; flex:1 }
.fix-history { padding:12px; background:rgba(24,160,88,.06); border-radius:6px }
.fix-history time { font-variant-numeric:tabular-nums }

.scan-grid :deep(.n-data-table-resize-button) {
  right: 0 !important;
  width: 10px !important;
}
.scan-grid :deep(.n-data-table-resize-button::after) {
  left: auto !important;
  right: 0 !important;
  height: 100% !important;
}

.edit-fields {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;max-height:62vh;overflow:auto;padding:4px}
.edit-fields label {display:grid;gap:4px}
.edit-fields .wide {grid-column:1/-1}
.batch { display:flex; gap:18px; flex-wrap:wrap }
.batch > div { display:grid; gap:6px }
.pager { display:flex; justify-content:space-between; align-items:center; margin-bottom:16px; flex-wrap:wrap; gap:10px }
input { max-width:100% }
</style>
