<template><div class="shell"><main><div class="head"><div><h2>漏洞监控</h2><n-text depth="3">WatchVuln 多源高价值漏洞情报</n-text></div><n-space><n-button type="info" :disabled="!checkedIds.length || schedulingBulkPush" :loading="schedulingBulkPush" @click="bulkPushAfterHour">批量推送（1小时后）（{{checkedIds.length}}）</n-button><n-text v-if="delayedPending" depth="3">延时待推送 {{delayedPending}} 条</n-text><n-button type="error" :disabled="!checkedIds.length" :loading="deleting" @click="bulkDelete">批量删除（{{checkedIds.length}}）</n-button><n-button :loading="enriching" @click="enrichOld">补全历史等级</n-button><n-button @click="openReviews">人工审核（{{pendingReviewCount}}）</n-button><n-button type="primary" :loading="refreshing" @click="refreshNow">立即采集</n-button><n-button @click="openManualCve">手动查询推送</n-button></n-space></div><n-space style="margin:20px 0"><n-input v-model:value="q" clearable placeholder="搜索标题 / CVE" @keyup.enter="queryMonitor"/><n-select v-model:value="severity" multiple clearable placeholder="严重程度" style="width:130px" :options="options" @update:value="queryMonitor"/><n-input v-model:value="source" clearable placeholder="来源" @keyup.enter="queryMonitor"/><n-select v-model:value="delivery" clearable placeholder="企业微信推送" style="width:185px" :options="deliveryOptions" @update:value="queryMonitor"/>
<n-button @click="queryMonitor">查询</n-button>
<n-button secondary type="primary" :loading="exporting" :disabled="loading" @click="exportMonitor" title="导出全部筛选结果、各来源原始数据及采集快照">导出 Excel（含原始数据）</n-button><n-text depth="3">共 {{total}} 组，当前显示 {{rows.length}} 组</n-text><n-text depth="3">每页</n-text><n-select :value="pageSize" :options="pageSizeOptions" style="width:110px" @update:value="changePageSize"/></n-space><div class="vulnerability-table-scroll"><n-data-table remote striped :row-key="row=>row.id" v-model:checked-row-keys="checkedIds" :columns="columns" :data="rows" :loading="loading" :scroll-x="1920" :single-line="false" size="small" :expanded-row-keys="expanded" @update:expanded-row-keys="expandRows" :pagination="pagination" @update:page="changePage" @update:page-size="changePageSize" @update:sorter="changeSorter"/></div><n-modal v-model:show="show" preset="card" :title="selected?.title||'漏洞详情'" style="width:min(850px,95vw)"><n-descriptions v-if="selected" bordered :column="2"><n-descriptions-item label="CVE">{{selected.cve||'--'}}</n-descriptions-item><n-descriptions-item label="严重程度">{{selected.severity}}</n-descriptions-item><n-descriptions-item label="来源">{{selected.from}}</n-descriptions-item><n-descriptions-item label="内容类型">{{contentLabel(selected)}}</n-descriptions-item><n-descriptions-item label="命中关键词"><n-space size="small"><n-tag v-for="kw in selected.matched_keywords||[]" :key="kw" size="small" type="info">{{kw}}</n-tag><span v-if="!(selected.matched_keywords||[]).length">—</span></n-space></n-descriptions-item><n-descriptions-item label="披露时间">{{formatDate(selected.disclosure)}}</n-descriptions-item><n-descriptions-item label="采集时间">{{formatDate(selected.first_seen)}}</n-descriptions-item><n-descriptions-item label="描述" :span="2"><div style="white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.7;max-height:340px;overflow:auto">{{selected.description||'暂无描述'}}</div></n-descriptions-item><n-descriptions-item label="原始数据" :span="2"><a v-if="rawLink(selected)" :href="rawLink(selected)" target="_blank" rel="noopener noreferrer">查看原始数据 ↗</a><span v-else>无原始链接</span></n-descriptions-item><n-descriptions-item label="修复建议" :span="2">{{selected.solutions}}</n-descriptions-item><n-descriptions-item v-if="selected.cve" label="完整 AI 研判" :span="2"><div style="white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.7;max-height:480px;overflow:auto">{{aiLoading?"正在加载……":aiDetail?.result||"暂无 AI 研判结果"}}</div></n-descriptions-item></n-descriptions></n-modal><n-modal v-model:show="showManualCve" preset="card" title="手动查询 CVE 并推送" style="width:min(650px,95vw)">
  <n-space vertical :size="16">
    <n-text depth="3">输入 CVE 编号，查询标题和危害等级。查询成功且等级明确后，才能选择立即推送或等待下次合并推送。</n-text>
    <n-space align="center">
      <n-input v-model:value="manualCve" clearable placeholder="CVE-2026-12345" style="width:min(340px,60vw)" @update:value="clearManualCveResult" @keyup.enter="queryManualCve"/>
      <n-button type="primary" :loading="manualSearching" :disabled="!manualCveValid || manualSending" @click="queryManualCve">查询</n-button>
    </n-space>
    <n-descriptions v-if="manualCveResult" bordered :column="1" label-placement="left">
      <n-descriptions-item label="CVE">{{manualCveResult.cve}}</n-descriptions-item>
      <n-descriptions-item label="漏洞标题">{{manualCveResult.title||'未查到标题'}}</n-descriptions-item>
      <n-descriptions-item label="危害等级"><n-tag :type="manualCveResult.severity==='严重'?'error':manualCveResult.severity==='高危'?'warning':'default'">{{manualCveResult.severity}}</n-tag></n-descriptions-item>
      <n-descriptions-item label="查询来源">{{manualCveResult.source}}</n-descriptions-item>
      <n-descriptions-item label="最早运行编号"><n-space align="center"><n-tag v-if="manualCveResult.earliest_run_id" type="success">#{{manualCveResult.earliest_run_id}}</n-tag><span v-else>未找到对应运行记录</span><router-link v-if="manualCveResult.earliest_run_id" :to="{path:'/run-records',query:{run:manualCveResult.earliest_run_id}}" @click="showManualCve=false">查看运行记录</router-link><n-button v-if="manualCveResult.earliest_run_id" size="small" type="primary" secondary :loading="manualDownloading" @click="downloadManualCve">下载查询记录</n-button></n-space></n-descriptions-item>
      <n-descriptions-item v-if="manualCveResult.matched_columns?.length" label="命中的CVE列"><n-space><n-tag v-for="col in manualCveResult.matched_columns" :key="col" type="info">{{col}}</n-tag></n-space></n-descriptions-item>
      <n-descriptions-item v-if="manualCveResult.earliest_run_id" label="处理结果">{{manualCveResult.match_outcome||"未记录"}}</n-descriptions-item>
      <n-descriptions-item v-if="manualCveResult.earliest_run_id" label="过滤原因"><span style="white-space:pre-wrap;overflow-wrap:anywhere">{{manualCveResult.match_filter_reason||"无"}}</span></n-descriptions-item>
      <n-descriptions-item v-if="manualCveResult.earliest_run_id" label="披露时间">{{manualCveResult.match_disclosure||"—"}}</n-descriptions-item>
    </n-descriptions>
    <n-alert v-if="manualCveResult&&!manualCveResult.ready" type="warning">标题或危害等级不完整，暂时无法推送。</n-alert>
    <n-space justify="end">
      <n-button @click="showManualCve=false">关闭</n-button>
      <n-button type="primary" :disabled="!manualCveReady" :loading="manualSending" @click="manualPush('send')">立即推送</n-button>
      <n-button type="info" :disabled="!manualCveReady" :loading="manualSending" @click="manualPush('queue')">等待下次推送</n-button>
    </n-space>
  </n-space>
</n-modal><n-modal v-model:show="showReviews" preset="card" title="人工审核与待推送队列" class="review-modal" style="width:98vw;max-width:98vw;max-height:92vh;overflow-y:auto;box-sizing:border-box"><n-space align="center" style="margin-bottom:14px;flex-wrap:wrap"><n-input v-model:value="reviewSearch" @update:value="changeReviewSearch" clearable placeholder="搜索漏洞标题 / CVE / 命中关键词 / 来源" style="width:min(420px,65vw)"/><n-select v-model:value="reviewStatusFilter" :options="reviewStatusOptions" style="width:160px" @update:value="changeReviewStatusFilter"/><n-select v-model:value="reviewSeverityFilter" :options="reviewSeverityFilterOptions" style="width:150px" @update:value="changeReviewStatusFilter"/><n-select v-model:value="reviewAiStatusFilter" :options="reviewAiStatusOptions" style="width:145px" @update:value="changeReviewStatusFilter"/><n-select v-model:value="reviewAiSeverityFilter" :options="reviewAiSeverityOptions" style="width:170px" @update:value="changeReviewStatusFilter"/><n-button secondary type="primary" :loading="reviewExporting" :disabled="reviewLoading || reviewMutationBusy" @click="exportReviews" title="导出符合当前条件的全部审核记录、原始数据和采集快照">导出 Excel（含原始数据）</n-button>
<n-text depth="3">找到 {{reviewPagination.itemCount}} 条 · 待审核 {{pendingReviewCount}} · 等待发送 {{queuedReviewCount}} · 已记录 {{recordedReviewCount}} · 已忽略 {{rejectedReviewCount}}</n-text><n-button type="primary" :disabled="!eligibleReviewCount || reviewMutationBusy" :loading="approvingReviews" @click="approveSelectedReviews">批量确认推送（{{eligibleReviewCount}}）</n-button><n-button type="primary" :disabled="!checkedReviewIds.length || reviewMutationBusy || reviewAiRunning" :loading="reviewAiRunning" @click="startReviewAi">批量 AI 研判（{{checkedReviewIds.length}}）</n-button><n-button type="info" :disabled="!checkedReviewIds.length || reviewMutationBusy" :loading="recordingReviews" @click="recordSelectedReviews">批量记录（{{checkedReviewIds.length}}）· 不推送</n-button><n-button type="warning" :disabled="!checkedReviewIds.length || reviewMutationBusy" :loading="rejectingReviews" @click="rejectSelectedReviews">批量忽略（{{checkedReviewIds.length}}）</n-button><n-button type="error" :disabled="!checkedReviewIds.length || reviewMutationBusy" :loading="deletingReviews" @click="deleteSelectedReviews">批量删除（{{checkedReviewIds.length}}）</n-button></n-space><n-alert type="warning" style="margin-bottom:12px">确认推送不会立即发送企业微信，下一次正常采集时合并推送；点击「忽略」只改变审核状态，不删除情报，仍可通过「已忽略」筛选查看处理时间并复盘。只有「删除」才会移除原始记录。</n-alert><div ref="reviewTableScroll" class="review-table-scroll"><n-data-table remote :loading="reviewLoading" v-model:checked-row-keys="checkedReviewIds" :row-key="row=>row.id" :columns="reviewColumns" :data="pending" :pagination="reviewPagination" @update:page-size="changeReviewPageSize" @update:page="changeReviewPage" :max-height="550" :scroll-x="2320" :single-line="false" size="small"/></div></n-modal><n-modal v-model:show="showReviewAiProgress" preset="card" title="批量 AI 等级核验" style="width:min(580px,95vw)" :mask-closable="!reviewAiRunning">
  <n-space vertical>
    <n-text>选中 {{reviewAiJob.selected||0}} 条，符合条件 {{reviewAiJob.total||0}} 条，跳过 {{reviewAiJob.skipped||0}} 条。</n-text>
    <n-text depth="3">当前阶段：{{reviewAiJob.stage||"正在准备"}}</n-text>
    <n-progress type="line" :percentage="reviewAiJob.total?Math.round((reviewAiJob.completed||0)*100/reviewAiJob.total):0" :processing="reviewAiRunning"/>
    <n-space><n-tag type="success">官方等级已核验 {{reviewAiJob.verified||0}}</n-tag><n-tag>无法判断 {{reviewAiJob.unknown||0}}</n-tag><n-tag type="warning">调用失败 {{reviewAiJob.failed||0}}</n-tag></n-space>
    <n-alert type="info">后端仅处理有合法 CVE、等级未知的待审核记录。AI 结果须经过 NVD 官方 CVSS 评分核验；不会自动修改等级或确认推送。</n-alert>
    <n-alert v-if="reviewAiJob.last_error" type="warning">{{reviewAiJob.last_error}}</n-alert>
    <n-space justify="end"><n-button :disabled="reviewAiRunning" @click="showReviewAiProgress=false">关闭</n-button></n-space>
  </n-space>
</n-modal><n-modal v-model:show="showReviewEdit" preset="card" title="编辑待审核漏洞" style="width:min(560px,95vw)"><n-space vertical>
<n-text depth="3">编辑保存只需满足一项：填写有效 CVE，或选择非「未知」等级。修改已有 CVE 的等级不会被其他来源的相同 CVE 阻拦；确认推送仍要求 CVE 和明确等级都齐全。</n-text>
<n-text>漏洞：{{editingReview?.title||'—'}}</n-text>
<n-text>CVE 编号</n-text><n-input v-model:value="reviewEditCve" placeholder="CVE-2026-12345" clearable/>
<n-text>危害等级</n-text><n-select v-model:value="reviewEditSeverity" :options="reviewSeverityOptions" style="width:100%"/>
<n-alert v-if="!readyToSaveApproval(reviewEditCve,reviewEditSeverity)" type="info">确认推送需要有效 CVE，且危害等级只能为严重或高危；编辑保存规则不变。</n-alert>
<n-space justify="end"><n-button @click="showReviewEdit=false">取消</n-button><n-button type="primary" :disabled="!canSaveReviewEdit(reviewEditCve,reviewEditSeverity)" :loading="savingReview" @click="saveReviewEdit">保存</n-button></n-space>
</n-space></n-modal><n-modal v-model:show="showProgress" :mask-closable="false" preset="card" title="本次采集进度" style="width:min(760px,95vw)"><div style="max-height:380px;overflow:auto"><div v-for="(item,i) in progressSummary.details" :key="i" style="padding:10px;border-bottom:1px solid #ddd"><strong>{{i+1}}. {{item.name}} — {{item.status==='running'?'采集中':item.status==='error'?'失败':'完成'}}</strong><div>检测 {{item.items}}　→ 直接处理 {{item.direct??item.primary??0}}　→ 待审核 {{item.review_count??item.secondary??0}}　→ 新增 {{item.new}}</div><div style="font-size:12px;color:#888;margin-top:5px">过滤：等级 {{item.filtered_severity||0}} / 时间 {{item.filtered_date||0}} / 日期缺失 {{item.missing_date||0}} / 关键词 {{item.filtered_keyword||0}} / 其他规则 {{item.filtered_rule||0}} / 历史 CVE {{item.filtered_history||0}}；新增历史记录 {{item.history_added||0}}</div></div></div><div style="margin-top:14px"><strong>{{progressStatus==='running'?'正在采集……':'采集结束'}}</strong><p>本次检测 {{progressSummary.items||0}} 条；直接处理 {{progressSummary.direct??progressSummary.primary??0}} 条；待审核 {{progressSummary.review_count??progressSummary.secondary??0}} 条；新增 {{progressSummary.new||0}} 条</p><p v-if="progressSummary.errors?.length" style="color:red">{{progressSummary.errors.join('；')}}</p></div><template #footer><n-button @click="closeProgress">关闭</n-button></template></n-modal></main></div></template>
<script setup>
import{h,ref,reactive,computed,onMounted,watch,nextTick}from'vue'
import{useRouter}from'vue-router'
import{useMessage,NButton,NDataTable,NInput,NSelect,NSpace,NText,NTag,NModal,NDescriptions,NDescriptionsItem,NAlert,NTooltip,NProgress}from'naive-ui'
import{list,detail,refresh}from'../api'
import axios from 'axios'
const router=useRouter(),msg=useMessage(),rows=ref([]),total=ref(0),loading=ref(false),refreshing=ref(false),page=ref(1),q=ref(''),severity=ref(["严重","高危"]),source=ref(''),show=ref(false),selected=ref(null)
const schedulingBulkPush=ref(false),delayedPending=ref(0)
async function reloadDelayedPushStatus(){
  try{
    const result=(await axios.get('/api/v1/vulnerabilities/bulk-push/status',{headers:manualAuth()})).data.data
    delayedPending.value=result?.pending||0
  }catch(_){}
}
async function bulkPushAfterHour(){
  const ids=[...new Set(checkedIds.value)]
  if(!ids.length || schedulingBulkPush.value)return
  if(ids.length>500){msg.warning('每次最多选中500组');return}
  if(!confirm('确认将选中的 '+ids.length+' 组漏洞安排在1小时后通过企业微信推送？仅严重/高危可发送；历史选择“已记录·不推送”的 CVE 本次也允许主动补推；同一 CVE 只发送一次。'))return
  schedulingBulkPush.value=true
  try{
    const result=(await axios.post('/api/v1/vulnerabilities/bulk-push',{ids},
      {headers:manualAuth(),timeout:30000})).data.data
    msg.success('已安排 '+result.scheduled+' 条，预计开始推送：'+formatDate(result.due_at)+(result.skipped?'；跳过 '+result.skipped+' 条':''))
    checkedIds.value=[]
    await reloadDelayedPushStatus()
  }catch(e){
    const detail=e.response?.data?.detail
    const reasons=Array.isArray(detail?.skipped)?detail.skipped.slice(0,4).map(x=>'#'+x.id+'：'+x.reason).join('；'):''
    msg.error('延时批量推送设置失败：'+(typeof detail==='string'?detail:detail?.message||e.message)+(reasons?'（'+reasons+'）':''))
  }finally{schedulingBulkPush.value=false}
}
const showManualCve=ref(false),manualCve=ref(''),manualCveResult=ref(null),manualSearching=ref(false),manualSending=ref(false),manualDownloading=ref(false)
const manualCveValid=computed(()=>/^CVE-\d{4}-\d{4,}$/i.test(manualCve.value.trim()))
const manualCveReady=computed(()=>!!manualCveResult.value?.ready && manualCveResult.value.cve===manualCve.value.trim().toUpperCase() && !manualSearching.value && !manualSending.value)
const manualAuth=()=>({Authorization:'Bearer '+(localStorage.getItem('token')||'')})
function openManualCve(){manualCve.value='';manualCveResult.value=null;showManualCve.value=true}
function clearManualCveResult(){manualCveResult.value=null}
async function queryManualCve(){
  if(!manualCveValid.value || manualSearching.value)return
  manualSearching.value=true
  manualCveResult.value=null
  try{
    const code=manualCve.value.trim().toUpperCase()
    const d=(await axios.get('/api/v1/manual-cve/lookup',{params:{cve:code},headers:manualAuth()})).data.data
    if(code===manualCve.value.trim().toUpperCase())manualCveResult.value=d
  }catch(e){msg.error(e.response?.data?.detail||e.message)}
  finally{manualSearching.value=false}
}
async function downloadManualCve(){
  const code=manualCveResult.value?.cve
  if(!code||!manualCveResult.value?.earliest_run_id||manualDownloading.value)return
  manualDownloading.value=true
  try{
    const response=await axios.get('/api/v1/manual-cve/lookup/export.xlsx',{
      params:{cve:code},headers:manualAuth(),responseType:'blob',timeout:120000
    })
    const blob=new Blob([response.data],{type:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'})
    const url=URL.createObjectURL(blob)
    const a=document.createElement('a')
    a.href=url
    a.download='cve_lookup_'+code+'.xlsx'
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(()=>URL.revokeObjectURL(url),1000)
  }catch(e){
    let reason=e.response?.data?.detail||e.message
    if(e.response?.data instanceof Blob){
      try{reason=JSON.parse(await e.response.data.text()).detail||reason}catch(_){}
    }
    msg.error('下载查询记录失败：'+reason)
  }finally{manualDownloading.value=false}
}
async function manualPush(action){
  if(!manualCveReady.value)return
  const code=manualCveResult.value.cve
  if(!confirm(action==='send'?'确认立即通过企业微信推送 '+code+'？':'确认将 '+code+' 加入下一次正常采集合并推送？'))return
  manualSending.value=true
  try{
    await axios.post('/api/v1/manual-cve/'+action,{cve:code},{headers:manualAuth(),timeout:60000})
    msg.success(action==='send'?'企业微信已确认发送成功':'已加入下次合并推送队列')
    showManualCve.value=false
    // Show the saved record immediately, including medium/low manual CVEs.
    q.value=code
    severity.value=[]
    source.value=''
    delivery.value=null
    pagination.page=1
    checkedIds.value=[]
    page.value=1
    await load()
  }catch(e){msg.error(e.response?.data?.detail||e.message)}
  finally{manualSending.value=false}
}
const aiLoading=ref(false),aiDetail=ref(null)
const enriching=ref(false)
async function enrichOld(){enriching.value=true;try{const d=(await axios.post('/api/v1/vulnerabilities/enrich-severity',{}, {headers:{Authorization:'Bearer '+(localStorage.getItem('token')||'')}})).data.data;msg.info('本次检查 '+d.checked+' 条，成功补全 '+d.updated+' 条；每次最多检查 8 条');await load()}catch(e){msg.error(e.response?.data?.detail||e.message)}finally{enriching.value=false}}
const related=ref({}),expanded=ref([])
function toggleGroup(id){expandRows(expanded.value.includes(id)?expanded.value.filter(key=>key!==id):[...expanded.value,id])}
async function expandRows(keys){expanded.value=keys;for(const id of keys){if(related.value[id]!==undefined)continue;related.value={...related.value,[id]:null};try{const d=await axios.get('/api/v1/vulnerabilities/'+id+'/related',{headers:{Authorization:'Bearer '+(localStorage.getItem('token')||'')}});related.value={...related.value,[id]:d.data.data}}catch(e){related.value={...related.value,[id]:[]};msg.error('读取关联漏洞失败')}}}
const reviewPagination=reactive({page:1,pageSize:20,itemCount:0,pageSizes:[20,50,100,200,500],showSizePicker:true});
function changeReviewPageSize(size){reviewPagination.pageSize=size;changeReviewStatusFilter()}
function changeReviewPage(p){reviewPagination.page=p;checkedReviewIds.value=[];loadReviews()}
const showReviewEdit=ref(false),editingReview=ref(null),reviewEditCve=ref(''),reviewEditSeverity=ref('未知'),savingReview=ref(false)
const reviewSeverityOptions=['严重','高危','中危','低危','未知'].map(x=>({label:x,value:x}))
function canSaveReviewEdit(cve,severity){return /^CVE-\d{4}-\d{4,}$/i.test((cve||'').trim()) || (!!severity && severity!=='未知')}
function readyToSaveApproval(cve,severity){return /^CVE-\d{4}-\d{4,}$/i.test((cve||'').trim()) && ['严重','高危'].includes(severity)}
function editReview(row){editingReview.value=row;reviewEditCve.value=row.cve||'';reviewEditSeverity.value=row.severity||'未知';showReviewEdit.value=true}
async function saveReviewEdit(){
  if(!editingReview.value||savingReview.value)return
  if(!canSaveReviewEdit(reviewEditCve.value,reviewEditSeverity.value)){msg.warning('请填写有效 CVE 或选择非未知等级');return}
  savingReview.value=true
  try{
    const data=(await reviewHttp.patch('/'+editingReview.value.id,{cve:reviewEditCve.value.trim().toUpperCase(),severity:reviewEditSeverity.value})).data.data
    msg.success('审核信息已保存')
    showReviewEdit.value=false
    patchReviewRows([{id:data.id,cve:data.cve,severity:data.severity}])
    await loadReviews(true)
  }catch(e){const d=e.response?.data?.detail;msg.error(typeof d==='string'?d:(d?JSON.stringify(d):e.message))}
  finally{savingReview.value=false}
}
const pending=ref([]),reviewSearch=ref(""),reviewStatusFilter=ref("pending"),reviewSeverityFilter=ref("all"),reviewAiStatusFilter=ref("not_analyzed"),reviewAiSeverityFilter=ref("all")
const reviewSeverityFilterOptions=[{label:"全部等级",value:"all"},{label:"严重",value:"严重"},{label:"高危",value:"高危"},{label:"中危",value:"中危"},{label:"低危",value:"低危"},{label:"未知",value:"未知"}]
const reviewAiStatusOptions=[{label:"全部 AI 状态",value:"all"},{label:"已 AI 研判",value:"analyzed"},{label:"未 AI 研判",value:"not_analyzed"}]
const reviewAiSeverityOptions=[{label:"全部 AI 等级建议",value:"all"},{label:"严重",value:"严重"},{label:"高危",value:"高危"},{label:"中危",value:"中危"},{label:"低危",value:"低危"},{label:"无危害",value:"无危害"},{label:"无法判断",value:"无法判断"}]
const reviewStatusOptions=[{label:"全部状态",value:"all"},{label:"待审核",value:"pending"},{label:"等待合并推送",value:"queued"},{label:"已记录·不推送",value:"recorded"},{label:"已忽略",value:"rejected"}]
const reviewCounts=ref({}),reviewLoading=ref(false)
const pendingReviewCount=computed(()=>reviewCounts.value.pending||0)
const queuedReviewCount=computed(()=>reviewCounts.value.queued||0)
const rejectedReviewCount=computed(()=>reviewCounts.value.rejected||0)
const recordedReviewCount=computed(()=>reviewCounts.value.recorded||0)
let reviewRequest=0,reviewSearchTimer=null
function changeReviewStatusFilter(){
  clearTimeout(reviewSearchTimer)
  reviewPagination.page=1;checkedReviewIds.value=[]
  loadReviews()
}
function changeReviewSearch(){
  clearTimeout(reviewSearchTimer)
  ++reviewRequest
  reviewPagination.page=1;checkedReviewIds.value=[];pending.value=[];reviewLoading.value=true
  reviewSearchTimer=setTimeout(()=>loadReviews(),250)
}
const showReviews=ref(false),checkedIds=ref([]),deleting=ref(false),checkedReviewIds=ref([]),deletingReviews=ref(false),recordingReviews=ref(false)
const approvingReviews=ref(false),rejectingReviews=ref(false),activeReviewAction=ref(null),reviewTableScroll=ref(null)
const reviewMutationBusy=computed(()=>approvingReviews.value||rejectingReviews.value||activeReviewAction.value!==null||deletingReviews.value||recordingReviews.value||savingReview.value)
const eligibleReviewCount=computed(()=>pending.value.filter(r=>checkedReviewIds.value.includes(r.id)&&r.review_status==='pending'&&readyToSaveApproval(r.cve,r.severity)).length)
let monitoringDirty=false
function markMonitoringDirty(){
  if(showReviews.value)monitoringDirty=true
  else load()
}
watch(showReviews,open=>{
  if(!open&&monitoringDirty){monitoringDirty=false;load()}
})
function captureReviewScroll(){
  const root=reviewTableScroll.value
  const nodes=root?[root,...root.querySelectorAll('.n-scrollbar-container,.n-data-table-base-table,.n-data-table-wrapper')]:[]
  const offsets=nodes.map(el=>({el,top:el.scrollTop,left:el.scrollLeft}))
  return ()=>nextTick(()=>{for(const {el,top,left} of offsets){if(el.isConnected){el.scrollTop=top;el.scrollLeft=left}}})
}
function matchesReviewFilters(row){
  if(!['pending','queued','recorded','rejected'].includes(row.review_status))return false
  if(reviewStatusFilter.value!=='all'&&row.review_status!==reviewStatusFilter.value)return false
  if(reviewSeverityFilter.value!=='all'&&(row.severity||'未知')!==reviewSeverityFilter.value)return false
  const term=(reviewSearch.value||'').trim().toLowerCase()
  return !term||[row.title,row.cve,row.matched_keyword,row.from,...(Array.isArray(row.matched_keywords)?row.matched_keywords:[])].some(v=>String(v||'').toLowerCase().includes(term))
}
function patchReviewRows(updates,deletedIds=[],deletedCves=[]){
  const restore=captureReviewScroll()
  const changed=new Map(updates.map(r=>[r.id,r]))
  const gone=new Set(deletedIds)
  const cves=new Set(deletedCves.map(c=>c.toUpperCase()))
  const before=pending.value.length
  pending.value=pending.value.filter(row=>{
    const patch=changed.get(row.id)
    if(patch){
      const {status,...fields}=patch
      Object.assign(row,fields)
      if(status)row.review_status=status
    }
    return !gone.has(row.id)&&!cves.has(String(row.cve||'').toUpperCase())&&matchesReviewFilters(row)
  })
  reviewPagination.itemCount=Math.max(0,reviewPagination.itemCount-(before-pending.value.length))
  const selectable=new Set(pending.value.filter(r=>r.review_status==='pending').map(r=>r.id))
  checkedReviewIds.value=checkedReviewIds.value.filter(id=>selectable.has(id))
  restore()
}

async function bulkDelete(){
  const ids=[...new Set(checkedIds.value)]
  if(!ids.length)return
  if(ids.length>500){msg.warning('每次最多选中 500 组，请分批删除');return}
  if(!confirm('确定永久删除选中的 '+ids.length+' 组漏洞？同一 CVE 的所有来源记录、关联审核、爬虫原始记录和 AI 研判数据将一起删除。此操作不可撤销。'))return
  deleting.value=true
  try{
    const response=await axios.post('/api/v1/vulnerabilities/bulk-delete',{ids},{headers:{Authorization:'Bearer '+(localStorage.getItem('token')||'')},timeout:120000})
    const result=response.data.data
    msg.success('已删除 '+(result.deleted||0)+' 条情报记录（选中 '+(result.selected||ids.length)+' 组）')
    checkedIds.value=[]
    page.value=1
    pagination.page=1
    await load()
    await loadReviews()
  }catch(e){
    const d=e.response?.data?.detail
    msg.error('批量删除失败：'+(typeof d==='string'?d:(d?JSON.stringify(d):e.message)))
  }finally{deleting.value=false}
}
const reviewExporting=ref(false)
function reviewParams(){
  return {status:reviewStatusFilter.value,ai_status:reviewAiStatusFilter.value,
    severity:reviewSeverityFilter.value,ai_severity:reviewAiSeverityFilter.value,
    q:reviewSearch.value||''}
}
function exportReviews(){
  return downloadExcel('reviews',reviewParams(),'人工审核',reviewExporting)
}
const reviewHttp=axios.create({baseURL:'/api/v1/reviews'})
const reviewAiRunning=ref(false),showReviewAiProgress=ref(false),reviewAiJob=ref({}),reviewAiSkill=ref(0)
let reviewAiPollTimer=null
async function loadReviewAiConfig(){
  try{
    const binding=await axios.get('/api/v1/settings/ai/skill-bindings',{headers:manualAuth()})
    reviewAiSkill.value=binding.data.data.review_ai||0
  }catch(e){msg.warning('AI 研判配置加载失败：'+(e.response?.data?.detail||e.message))}
}
async function startReviewAi(){
  if(!checkedReviewIds.value.length||reviewAiRunning.value)return
  if(!reviewAiSkill.value){msg.warning('请先在公共配置 → Skill 配置中关联“人工审核批量 AI 研判” Skill');return}
  const rows=pending.value.filter(r=>checkedReviewIds.value.includes(r.id))
  const eligible=rows.filter(r=>r.review_status==='pending' && r.severity==='未知' && /^CVE-\d{4}-\d{4,}$/i.test(r.cve||''))
  if(!eligible.length){msg.warning('选中记录没有符合条件的项目：需要合法 CVE、等级未知、状态待审核');return}
  if(!confirm('将 '+eligible.length+' 条符合条件的 CVE 交给 AI 批量核验？已核实的等级会自动补到「危害等级」，但不会自动确认或推送。'))return
  try{
    const d=(await reviewHttp.post('/ai/start',{ids:[...checkedReviewIds.value],skill_id:reviewAiSkill.value})).data.data
    reviewAiJob.value={status:'running',selected:d.selected,total:d.eligible,skipped:d.skipped,completed:0,verified:0,unknown:0,failed:0}
    showReviewAiProgress.value=true
    reviewAiRunning.value=true
    if(reviewAiPollTimer)clearInterval(reviewAiPollTimer)
    const poll=async()=>{
      try{
        const result=(await reviewHttp.get('/ai/status/'+d.job_id)).data.data
        reviewAiJob.value=result
        if(result.status!=='running'){
          clearInterval(reviewAiPollTimer);reviewAiPollTimer=null
          reviewAiRunning.value=false
          await loadReviews(true)
          if(result.status==='done')msg.success('批量 AI 研判已结束，有依据等级 '+result.verified+' 条，无法判断 '+result.unknown+' 条')
          else msg.error(result.last_error||'AI 任务失败')
        }
      }catch(e){
        clearInterval(reviewAiPollTimer);reviewAiPollTimer=null
        reviewAiRunning.value=false
        msg.error('查询 AI 任务进度失败：'+(e.response?.data?.detail||e.message))
      }
    }
    await poll()
    if(reviewAiRunning.value)reviewAiPollTimer=setInterval(poll,2000)
  }catch(e){reviewAiRunning.value=false;msg.error(e.response?.data?.detail||e.message)}
}

reviewHttp.interceptors.request.use(c=>{c.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return c})
async function loadReviews(silent=false){
  clearTimeout(reviewSearchTimer)
  const request=++reviewRequest
  if(!showReviews.value){
    try{
      const d=(await reviewHttp.get('/counts')).data.data
      if(request===reviewRequest)reviewCounts.value=d||{}
    }catch(e){if(request===reviewRequest)msg.error(e.response?.data?.detail||e.message)}
    return
  }
  if(!silent)reviewLoading.value=true
  try{
    const d=(await reviewHttp.get('/page',{params:{
      page:reviewPagination.page,size:reviewPagination.pageSize,
      ...reviewParams()
    }})).data.data
    if(request!==reviewRequest)return
    const restore=silent?captureReviewScroll():null
    // Keep existing row identities: only patch changed fields and fill the gaps
    // created by handled records, without emptying/rebuilding the table.
    const existing=new Map(pending.value.map(row=>[row.id,row]))
    pending.value=d.list.map(row=>existing.has(row.id)?Object.assign(existing.get(row.id),row):row)
    const selectable=new Set(pending.value.filter(r=>r.review_status==='pending').map(r=>r.id))
    checkedReviewIds.value=checkedReviewIds.value.filter(id=>selectable.has(id))
    reviewPagination.itemCount=d.total;reviewPagination.page=d.page
    reviewCounts.value=d.counts||{}
    if(restore)restore()
  }catch(e){if(request===reviewRequest)msg.error(e.response?.data?.detail||e.message)}
  finally{if(request===reviewRequest)reviewLoading.value=false}
}
function openReviews(){
  checkedReviewIds.value=[];pending.value=[]
  reviewPagination.page=1;reviewPagination.pageSize=20;reviewPagination.itemCount=0
  reviewStatusFilter.value='pending';reviewAiStatusFilter.value='not_analyzed'
  reviewSeverityFilter.value='all';reviewAiSeverityFilter.value='all';reviewSearch.value=''
  showReviews.value=true
  loadReviews();loadReviewAiConfig()
}
async function reviewAction(row,action){
  if(reviewMutationBusy.value)return
  if(row.review_status!=='pending'){msg.warning('该记录已经处理，请查看审核状态');return}
  if(action==='approve'){
    if(!readyToSaveApproval(row.cve,row.severity)){msg.warning('请先编辑并保存有效 CVE，且等级只能为严重或高危');return}
    if(!confirm('确认将 '+row.cve+' 加入下次采集合并推送？本次不会立即发送企业微信。'))return
  }
  activeReviewAction.value=row.id
  try{
    const data=(await reviewHttp.post('/'+row.id+'/'+action)).data.data
    patchReviewRows([data])
    msg.success(action==='approve'?(data.duplicate?'该 CVE 历史已推送，不再重复推送':'已加入下次合并推送队列'):'已忽略')
    if(data.duplicate)markMonitoringDirty()
    await loadReviews(true)
  }catch(e){const d=e.response?.data?.detail;msg.error(typeof d==='string'?d:(d?JSON.stringify(d):e.message))}
  finally{activeReviewAction.value=null}
}
async function rejectSelectedReviews(){
  const ids=[...new Set(checkedReviewIds.value)]
  if(!ids.length||reviewMutationBusy.value)return
  if(ids.length>500){msg.warning('每次最多忽略 500 条，请分批操作');return}
  if(!confirm('确定忽略选中的 '+ids.length+' 条待审核记录？可在「已忽略」中查看。同一 CVE 的其他来源仍可能进入审核。'))return
  rejectingReviews.value=true
  try{
    const data=(await reviewHttp.post('/bulk-reject',{ids})).data.data
    patchReviewRows(data.items)
    msg.success('已忽略 '+data.rejected+' 条记录')
    await loadReviews(true)
  }catch(e){
    const detail=e.response?.data?.detail
    msg.error('批量忽略失败：'+(typeof detail==='string'?detail:e.message))
    if(e.response?.status===409)await loadReviews(true)
  }finally{rejectingReviews.value=false}
}
async function approveSelectedReviews(){
  const ids=[...new Set(checkedReviewIds.value)]
  if(!eligibleReviewCount.value||reviewMutationBusy.value)return
  if(ids.length>500){msg.warning('一次最多审核 500 条');return}
  const eligible=eligibleReviewCount.value
  if(!confirm('确认将 '+eligible+' 条符合条件的 CVE 加入下次推送队列？'+(ids.length>eligible?'\n其余 '+(ids.length-eligible)+' 条不符合条件，将保留待审核。':'')+'\n每轮最多发送 30 条，超出部分顺延。'))return
  approvingReviews.value=true
  try{
    const data=(await reviewHttp.post('/bulk-approve',{ids})).data.data
    patchReviewRows(data.updated||[])
    if(data.duplicates)markMonitoringDirty()
    msg.success('已加入待推送 '+data.queued+' 条'+(data.duplicates?'；历史已推送 '+data.duplicates+' 条':''))
    if(data.skipped?.length)msg.warning('跳过 '+data.skipped.length+' 条（保留原状态）：'+data.skipped.slice(0,3).map(r=>'#'+r.id+' '+r.reason).join('；'))
    await loadReviews(true)
  }catch(e){const d=e.response?.data?.detail;msg.error(typeof d==='string'?d:(d?JSON.stringify(d):e.message))}
  finally{approvingReviews.value=false}
}
async function deleteReviews(ids){
  if(!ids.length||reviewMutationBusy.value)return
  if(ids.length>500){msg.warning('每次最多删除 500 条待审核记录，请分批操作');return}
  const selectedRows=pending.value.filter(row=>ids.includes(row.id))
  const cves=[...new Set(selectedRows.map(row=>row.cve).filter(Boolean))]
  const scope=cves.length?'这些 CVE 的全部来源情报也会删除：\n'+cves.slice(0,15).join('、')+(cves.length>15?' 等 '+cves.length+' 个':''):'选中项目没有 CVE，仅删除对应情报'
  if(!confirm('确定永久删除 '+ids.length+' 条待审核项目？\n'+scope+'\n同时删除关联审核、原始爬虫和 AI 研判数据；历史运行记录保留。此操作不可撤销。'))return
  deletingReviews.value=true
  try{
    const response=await reviewHttp.post('/bulk-delete',{ids})
    const result=response.data.data
    msg.success('删除成功：审核 '+result.deleted_reviews+' 条，情报 '+result.deleted_vulnerabilities+' 条，爬虫原始记录 '+result.deleted_crawler_findings+' 条')
    patchReviewRows([],ids,result.cves||[])
    markMonitoringDirty()
    await loadReviews(true)
  }catch(e){msg.error(e.response?.data?.detail||e.message)}
  finally{deletingReviews.value=false}
}
async function recordSelectedReviews(){
  const ids=[...new Set(checkedReviewIds.value)]
  if(!ids.length||reviewMutationBusy.value)return
  if(ids.length>500){msg.warning('一次最多记录 500 条');return}
  if(!confirm('确认仅记录选中的 '+ids.length+' 条情报？\n这些记录会出现在「漏洞监控」，不会进入待推送队列，也不会自动发送企业微信。'))return
  recordingReviews.value=true
  try{
    const data=(await reviewHttp.post('/bulk-record',{ids})).data.data
    msg.success('已记录 '+data.recorded+' 条到漏洞监控，未发送任何消息')
    patchReviewRows(ids.map(id=>({id,status:'recorded',reviewed_at:data.reviewed_at})))
    markMonitoringDirty()
    await loadReviews(true)
  }catch(e){
    const d=e.response?.data?.detail
    msg.error(typeof d==='string'?d:(d?JSON.stringify(d):e.message))
  }finally{recordingReviews.value=false}
}
async function deleteSelectedReviews(){await deleteReviews([...checkedReviewIds.value])}
async function deleteOneReview(row){await deleteReviews([row.id])}
function displayReviewTitle(title){return String(title||'').replace(/^\[待核实\s+CVE-\d{4}-\d{4,}\]\s*/i,'')}
const reviewColumns=[
  {type:'selection',multiple:true,fixed:'left',disabled:r=>r.review_status!=='pending'},
  {title:'操作',key:'actions',width:240,fixed:'left',render:r=>r.review_status!=='pending'
    ? h(NTag,{type:r.review_status==='queued'?'info':'default'},()=>r.review_status==='queued'&&!['严重','高危'].includes(r.severity)?'未推送·等级不符':r.review_status==='queued'?'等待合并推送':r.review_status==='recorded'?'已记录·不推送':'已忽略（保留复盘）')
    : h(NSpace,{},()=>[
      h(NButton,{size:'small',disabled:reviewMutationBusy.value,onClick:()=>editReview(r)},()=> '编辑'),
      h(NButton,{size:'small',type:'primary',loading:activeReviewAction.value===r.id,disabled:reviewMutationBusy.value||!readyToSaveApproval(r.cve,r.severity),onClick:()=>reviewAction(r,'approve')},()=> '确认推送'),
      h(NButton,{size:'small',disabled:reviewMutationBusy.value,onClick:()=>reviewAction(r,'reject')},()=> '忽略'),
      h(NButton,{size:'small',type:'error',disabled:reviewMutationBusy.value,onClick:()=>deleteOneReview(r)},()=> '删除')
    ])},
  {title:'审核状态',key:'review_status',width:110,render:r=>h(NTag,{size:'small',type:r.review_status==='pending'?'warning':r.review_status==='queued'?'info':r.review_status==='recorded'?'success':'default'},()=>({pending:'待审核',queued:'等待发送',recorded:'已记录·不推送',rejected:'已忽略'})[r.review_status]||r.review_status)},
  {title:'处理时间',key:'reviewed_at',width:180,render:r=>r.reviewed_at?formatDate(r.reviewed_at):'—'},
  {title:'漏洞标题',key:'title',minWidth:240,render:r=>h('span',{style:{whiteSpace:'normal',overflowWrap:'anywhere'}},displayReviewTitle(r.title)||'—')},
  {title:'CVE',key:'cve',width:155,render:r=>r.cve||'—'},
  {title:'危害等级',key:'severity',width:95,render:r=>r.severity||'未知'},
  {title:'AI 等级建议',key:'review_ai',width:160,render:r=>{
    const result=r.ai_result
    if(!result)return '—'
    return h(NTag,{size:'small',type:result.severity==='严重'?'error':result.severity==='高危'?'warning':result.severity==='无法判断'?'default':'success'},()=>result.severity)
  }},
  {title:'AI 依据 URL',key:'review_ai_url',width:240,render:r=>{
    const result=r.ai_result
    return result?.evidence_url
      ? h('a',{href:result.evidence_url,target:'_blank',rel:'noopener noreferrer',style:{overflowWrap:'anywhere'}},result.evidence_url)
      : h('span',{title:result?.verification||'尚未研判'},result?.verification||'—')
  }},
  {title:'最近更新时间',key:'ai_last_updated',width:188,render:r=>{
    const result=r.ai_result
    return result?.last_updated ? formatDate(result.last_updated) : '—'
  }},
  {title:'命中关键词',key:'matched_keywords',minWidth:170,render:renderMatchedKeywords},
  {title:'审核原因',key:'matched_keyword',width:120},
  {title:'来源',key:'from',width:125,render:r=>r.from||r.source||'--'},
  {title:'采集时间',key:'first_seen',width:175,render:r=>formatDate(r.first_seen)},

]
function renderMatchedKeywords(row){
  const keywords=Array.isArray(row.matched_keywords)?row.matched_keywords:[]
  return keywords.length
    ? h(NSpace,{size:4,wrap:true},()=>keywords.map(keyword=>
        h(NTag,{size:'small',type:'info',bordered:false,key:keyword},()=>keyword)))
    : h('span',{style:{color:'#999'}},'—')
}
function renderWecomStatus(row){
  const sent=row.wecom_sent===true || Number(row.group_sent_count||0)>0
  const status=sent?'已推送':'未推送'
  const tooltip=(sent?'已有企业微信成功推送记录':'尚无成功推送记录')+
    (row.wecom_sent_at && sent?'；最近成功时间：'+formatDate(row.wecom_sent_at):'')
  const type=sent?'success':'default'
  return h(NTooltip,{trigger:'hover',placement:'top'},{
    trigger:()=>h(NTag,{size:'small',type},()=>status),
    default:()=>tooltip
  })
}
function contentLabel(row){return row.content_type==='article'||row.content_type==='article_review'?'安全文章':'漏洞情报'}
function rawLink(row){const links=Array.isArray(row.references)?row.references:[];return links.find(x=>{try{const u=new URL(x);return u.protocol==='https:'||u.protocol==='http:'}catch{return false}})||''}
function rawButton(row){const url=rawLink(row);return url?h(NButton,{size:'small',text:true,type:'primary',tag:'a',href:url,target:'_blank',rel:'noopener noreferrer'},()=> '原始数据'):h(NButton,{size:'small',text:true,disabled:true},()=> '无原始链接')}
const options=['严重','高危','中危','低危','未知'].map(v=>({label:v,value:v}))
const pageSize=ref(100),pageSizeOptions=[20,50,100,200,500].map(v=>({label:String(v),value:v})),sortBy=ref("disclosure"),sortOrder=ref("desc")
const pagination=reactive({page:1,pageSize:100,itemCount:0,showSizePicker:true,pageSizes:[20,50,100,200,500],prefix:({itemCount})=>`共 ${itemCount} 条`})
function changePageSize(size){pageSize.value=size;pagination.pageSize=size;page.value=1;pagination.page=1;checkedIds.value=[];load()}
function changeSorter(sorter){
  // Naive UI cycles ascend -> descend -> false. Never leave the table in an unsorted state.
  const key=(sorter?.columnKey === 'from' ? 'source' : sorter?.columnKey) || 'disclosure'
  const order=sorter?.order
  sortBy.value=key
  sortOrder.value=order==='ascend'?'asc':'desc'
  page.value=1
  pagination.page=1
  checkedIds.value=[]
  load()
}
function columnSortOrder(key){
  return sortBy.value===key?(sortOrder.value==='asc'?'ascend':'descend'):false
}
function formatDate(value){if(!value)return '--';let normalized=String(value).trim();if(/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d/.test(normalized)&&!/(Z|[+-]\d\d:?\d\d)$/.test(normalized))normalized=normalized.replace(' ','T')+'Z';let d=new Date(normalized);if(Number.isNaN(d.getTime()))return value;return new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}).format(d)}
const retryingCounts = reactive(new Set())
async function retryDeviceCount(cve) {
  if (retryingCounts.has(cve)) return
  retryingCounts.add(cve)
  try {
    await axios.post('/api/v1/mde/device-counts/'+encodeURIComponent(cve)+'/retry', {}, {headers:manualAuth()})
    for (const item of [...rows.value, ...Object.values(related.value).flat()]) {
      if (item?.cve?.trim().toUpperCase() === cve && item.device_count_status === 'failed') {
        item.device_count_status = 'queued'
      }
    }
    msg.success('已加入重试队列，稍后刷新查看结果')
  } catch (e) {
    msg.error(e.response?.data?.detail || '重试失败，请刷新列表')
  } finally {
    retryingCounts.delete(cve)
  }
}
const deviceColumn = {
  title: '受影响设备', key: 'affected_devices', width: 120, align: 'center',
  render(row) {
    const cve = row.cve?.trim().toUpperCase()
    if (!cve || row.severity !== '严重') return '—'
    if (row.device_count_status === 'failed') {
      return h(NButton, {text:true, type:'error', loading:retryingCounts.has(cve),
        onClick:()=>retryDeviceCount(cve)}, ()=>'失败 · 重试')
    }
    if (['queued','running'].includes(row.device_count_status)) return '查询中'
    if (!Number.isInteger(row.affected_devices)) return '—'
    return h(NButton, {text:true, type:'primary', title:'查看 MDE CVE 查询 · '+cve,
      onClick:()=>router.push({path:'/mde-cve-lookup',query:{cve}})}, ()=>String(row.affected_devices))
  }
}
const columns = computed(() => [
  {
    type: 'expand',
    expandable: row => (row.group_count || 1) > 1,
    renderExpand: row => {
      if (related.value[row.id] == null) return h('span', '正在加载...')
      const relatedColumns = [
        { title: '标题', key: 'title', minWidth: 250, render: item => h(NButton, { text: true, type: 'primary', onClick: () => open(item.id) }, () => item.title) },
        { title: '等级', key: 'severity', width: 90 },
        deviceColumn,
        { title: '内容类型', key: 'content_type', width: 110, render: item => contentLabel(item) },
        { title: '命中关键词', key: 'matched_keywords', width: 210, render: item => renderMatchedKeywords(item) },
        { title: '企业微信推送', key: 'wecom_sent', width: 125, render: item => renderWecomStatus(item) },
        { title: '来源', key: 'from', width: 140 },
        { title: '披露时间', key: 'disclosure', width: 190, render: item => formatDate(item.disclosure) },
        { title: '采集时间', key: 'first_seen', width: 190, render: item => formatDate(item.first_seen) },
        { title: '原始数据', key: 'raw', width: 100, render: item => rawButton(item) }
      ]
      return h('div', { style: { padding: '10px 12px' } }, [
        h('div', { style: { marginBottom: '8px', color: '#666' } }, '相同 CVE 的全部 ' + (related.value[row.id]?.length || 0) + ' 条情报'),
        h(NDataTable, { size: 'small', bordered: true, columns: relatedColumns, data: related.value[row.id] || [], pagination: false, rowKey: item => item.id })
      ])
    }
  },
  { type: 'selection', multiple: true },
  { title: '等级', key: 'severity', sorter: true, sortOrder: columnSortOrder('severity'), width: 90, render: row => h(NTag, { type: row.severity === '严重' ? 'error' : 'warning' }, () => row.severity || '未知') },
  deviceColumn,
  { title: '漏洞标题', key: 'title', sorter: true, sortOrder: columnSortOrder('title'), minWidth: 300, render: row => h(NButton, { text: true, type: 'primary', onClick: () => (row.group_count||1)>1 ? toggleGroup(row.id) : open(row.id) }, () => h('span', { style: { whiteSpace: 'normal', overflowWrap: 'anywhere', textAlign: 'left', lineHeight: '1.5', display: 'inline-block' } }, row.title)) },
  { title: '内容类型', key: 'content_type', width: 110, render: row => h(NTag, { type: row.content_type==='article'?'info':'success' }, () => contentLabel(row)) },
  { title: '命中关键词', key: 'matched_keywords', width: 210, render: row => renderMatchedKeywords(row) },
  { title: '企业微信推送', key: 'wecom_sent', width: 125, render: row => renderWecomStatus(row) },
  { title: 'CVE', key: 'cve', sorter: true, sortOrder: columnSortOrder('cve'), width: 160, render: row => (row.group_count||1)>1 ? h(NButton,{text:true,type:'primary',onClick:()=>toggleGroup(row.id)},()=>row.cve+' ('+row.group_count+')') : (row.cve||'—') },
  { title: '来源', key: 'from', sorter: true, sortOrder: columnSortOrder('source'), width: 150, ellipsis: { tooltip: true } },
  { title: '披露时间', key: 'disclosure', sorter: true, sortOrder: columnSortOrder('disclosure'), width: 185, render: row => formatDate(row.disclosure) },
  { title: '采集时间', key: 'first_seen', sorter: true, sortOrder: columnSortOrder('first_seen'), width: 185, render: row => formatDate(row.first_seen) },
  { title: '原始数据', key: 'raw', width: 100, render: row => rawButton(row) }
])
const delivery=ref(null),exporting=ref(false)
const deliveryOptions=[{label:'企业微信已推送',value:'sent'},{label:'企业微信未推送',value:'unsent'}]
function monitorParams(){
  return {sort_by:sortBy.value,sort_order:sortOrder.value,q:q.value||'',
    severity:(severity.value||[]).join(','),source:source.value||'',
    wecom_sent:delivery.value==null?undefined:delivery.value==='sent'}
}
function queryMonitor(){changePage(1)}
let loadVersion=0
async function load(){
  const version=++loadVersion
  loading.value=true
  try{
    const r=await list({...monitorParams(),page:page.value,size:pageSize.value,grouped:true})
    if(version!==loadVersion)return
    rows.value=r.data.list
    expanded.value=[]
    related.value={}
    total.value=r.data.total
    pagination.itemCount=total.value
  }catch(e){if(version===loadVersion)msg.error(e.message)}
  finally{if(version===loadVersion)loading.value=false}
}
function exportMonitor(){
  return downloadExcel('vulnerabilities',monitorParams(),'漏洞监控',exporting)
}
async function downloadExcel(resource,params,name,busy){
  if(busy.value)return
  busy.value=true
  try{
    const response=await axios.get('/api/v1/'+resource+'/export.xlsx',{
      params,headers:manualAuth(),responseType:'blob',timeout:300000
    })
    const url=URL.createObjectURL(response.data)
    const link=document.createElement('a')
    link.href=url
    link.download=name+'_'+new Date().toLocaleDateString('sv-SE',{timeZone:'Asia/Shanghai'})+'.xlsx'
    document.body.appendChild(link)
    link.click()
    link.remove()
    setTimeout(()=>URL.revokeObjectURL(url),1000)
  }catch(e){
    let reason=e.message
    if(e.response?.data instanceof Blob){
      try{reason=JSON.parse(await e.response.data.text()).detail||reason}catch(_){}
    }
    msg.error('导出失败：'+reason)
  }finally{busy.value=false}
}
async function open(id){
  try{
    selected.value=(await detail(id)).data
    show.value=true
    aiDetail.value=null
    if(!selected.value.cve)return
    aiLoading.value=true
    try{
      const response=await axios.get('/api/v1/settings/ai/results/by-cve/'+encodeURIComponent(selected.value.cve),{headers:{Authorization:'Bearer '+localStorage.getItem('token')}})
      aiDetail.value=response.data.data
    }catch(e){msg.error('读取 AI 研判失败')}
    finally{aiLoading.value=false}
  }catch(e){msg.error(e.message)}
}
const showProgress=ref(false),progressStatus=ref('running'),progressSummary=ref({details:[]})
let progressTimer=null,autoCloseTimer=null
function closeProgress(){showProgress.value=false;if(autoCloseTimer)clearTimeout(autoCloseTimer)}
async function refreshNow(){
  if(refreshing.value)return
  refreshing.value=true
  showProgress.value=true
  progressStatus.value='running'
  progressSummary.value={details:[],items:0,direct:0,review_count:0,new:0,errors:[]}
  if(autoCloseTimer)clearTimeout(autoCloseTimer)
  try{
    const headers={Authorization:'Bearer '+(localStorage.getItem('token')||'')}
    const start=await axios.post('/api/v1/vulnerabilities/refresh/start',{},{headers})
    const jobId=start.data.data.job_id
    const poll=async()=>{
      try{
        const res=await axios.get('/api/v1/vulnerabilities/refresh/status/'+jobId,{headers})
        const job=res.data.data
        progressSummary.value=job.summary
        progressStatus.value=job.status
        if(job.status!=='running'){
          clearInterval(progressTimer)
          progressTimer=null
          refreshing.value=false
          await load()
          await loadReviews()
          if(job.status==='error')msg.error(job.error||'采集失败')
          if(job.status==='done'&&!job.summary.new&&!job.summary.errors?.length)
            autoCloseTimer=setTimeout(()=>{showProgress.value=false},3000)
        }
      }catch(e){
        clearInterval(progressTimer)
        progressTimer=null
        refreshing.value=false
        progressStatus.value='error'
        msg.error(e.message)
      }
    }
    await poll()
    if(progressStatus.value==='running')progressTimer=setInterval(poll,1000)
  }catch(e){refreshing.value=false;progressStatus.value='error';msg.error(e.response?.data?.detail||e.message)}
}
function changePage(p){page.value=p;pagination.page=p;checkedIds.value=[];load()}
function logout(){localStorage.removeItem('token');router.push('/login')}
onMounted(()=>{load();loadReviews();reloadDelayedPushStatus()})
</script>
<style scoped>.shell{min-height:100vh;background:#f5f7fa;color:#243447;min-width:0}header{height:64px;background:#fff;display:flex;align-items:center;gap:36px;padding:0 32px;border-bottom:1px solid #eee}header strong{color:#2080f0;font-size:20px}header nav{flex:1}main{box-sizing:border-box;width:calc(100% - 32px);max-width:none;min-width:0;margin:16px auto;background:#fff;padding:clamp(10px,2vw,24px);border-radius:10px;overflow:hidden}.head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.head h2{margin:0}.vulnerability-table-scroll{width:100%;min-width:0;max-width:100%;overflow-x:auto;overscroll-behavior-x:contain;-webkit-overflow-scrolling:touch}.vulnerability-table-scroll :deep(.n-data-table){min-width:0}.vulnerability-table-scroll :deep(.n-data-table-base-table){overflow-x:auto}.review-table-scroll{width:100%;min-width:0;max-width:100%;overflow-x:auto;overscroll-behavior-x:contain;-webkit-overflow-scrolling:touch}.review-table-scroll :deep(.n-data-table){min-width:0}.review-table-scroll :deep(.n-data-table-base-table){overflow-x:auto}.review-modal :deep(.n-card__content){min-width:0;overflow-x:hidden}@media(max-width:760px){main{width:calc(100% - 12px);margin:6px auto;padding:8px}}</style>
