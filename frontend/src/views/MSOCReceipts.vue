<template>
  <div class="receipts">
    <n-space align="center" justify="space-between">
      <div>
        <h2>MSOC 接收日志</h2>
        <n-text depth="3">SCC_TT · {{ path || '服务器接收与入库记录' }}</n-text>
      </div>
      <n-space align="center">
        <n-switch v-model:value="live" :disabled="backup !== 0" aria-label="自动刷新"/>
        每 5 秒刷新
        <n-button :loading="loading" @click="load">刷新</n-button>
      </n-space>
    </n-space>
    <n-card size="small" style="margin-top:18px">
      <n-space align="center">
        <n-select v-model:value="backup" :options="files" style="width:160px" @update:value="changeFile"/>
        <n-select v-model:value="limit" :options="limits" style="width:140px" @update:value="load"/>
        <n-input v-model:value="draft" placeholder="工单号、请求编号、IP 或关键词" clearable
          :maxlength="200" style="width:min(290px,70vw)" @keyup.enter="search" @clear="clearSearch"/>
        <n-button type="primary" @click="search">搜索</n-button>
        <n-checkbox v-model:checked="failed" @update:checked="load">只看失败和警告</n-checkbox>
      </n-space>
      <div class="meta">
        <span>最新在前 · {{ rows.length }} 行{{ keyword ? ' · 包含「'+keyword+'」' : '' }}</span>
        <span v-if="updated">上次读取 {{ updated }}</span>
      </div>
      <n-alert v-if="error" type="error">{{ error }}</n-alert>
      <n-empty v-else-if="!rows.length" :description="loading ? '正在读取日志' : '没有匹配的日志行'"/>
      <div v-else class="console" tabindex="0" aria-label="接收日志原文">
        <div v-for="(line,i) in rows" :key="i" :class="tone(line)" class="receipt-line">
          <span>{{ line }}</span>
          <n-button v-if="requestId(line)" size="tiny" secondary @click="showBody(line)">查看请求体</n-button>
        </div>
      </div>
    </n-card>
    <n-modal v-model:show="detailOpen" preset="card" title="MSOC 原始请求体" style="width:min(1000px,96vw)">
      <n-space justify="space-between" align="center" style="margin-bottom:12px">
        <n-text depth="3">请求编号：{{ detailId }} · {{ detailBytes }} 字节</n-text>
        <n-button :disabled="!detailText" @click="copyBody">复制正文</n-button>
      </n-space>
      <n-spin :show="detailLoading">
        <n-alert v-if="detailError" type="error">{{ detailError }}</n-alert>
        <pre v-else class="body-detail">{{ detailText }}</pre>
      </n-spin>
    </n-modal>
  </div>
</template>

<script setup>
import {ref,onMounted,onBeforeUnmount} from 'vue'
import {NAlert,NButton,NCard,NCheckbox,NEmpty,NInput,NModal,NSelect,NSpace,NSpin,NSwitch,NText} from 'naive-ui'
import {receiptLogs,receiptBody} from '../api'

const files = Array.from({length:6},(_,value)=>({value,label:value?'msoc.log.'+value:'msoc.log（当前）'}))
const limits = [50,100,200,500,1000].map(value=>({value,label:'最新 '+value+' 行'}))
const backup=ref(0), limit=ref(100), failed=ref(false), live=ref(false)
const draft=ref(''), keyword=ref(''), path=ref(''), rows=ref([])
const error=ref(''), updated=ref(''), loading=ref(false)
const detailOpen=ref(false), detailLoading=ref(false), detailId=ref('')
const detailText=ref(''), detailError=ref(''), detailBytes=ref(0)
function requestId(line){
  return /\brequest_id=([a-f0-9]{32})\b/.exec(line)?.[1] || ''
}
async function showBody(line){
  const id=requestId(line)
  if(!id)return
  detailId.value=id;detailOpen.value=true;detailLoading.value=true
  detailText.value='';detailError.value='';detailBytes.value=0
  try{
    const {data}=await receiptBody(id)
    if(detailId.value!==id)return
    detailText.value=data.data.body
    detailBytes.value=data.data.bytes
  }catch(e){
    if(detailId.value!==id)return
    detailError.value=e.response?.data?.detail||'读取请求体失败'
  }finally{
    if(detailId.value===id)detailLoading.value=false
  }
}
async function copyBody(){
  try{await navigator.clipboard.writeText(detailText.value)}
  catch(e){detailError.value='复制失败，请直接选中文本复制'}
}

let controller, timer
function tone(line){
  if (/^(ERROR|CRITICAL) /.test(line)) return 'error'
  if (line.startsWith('WARNING ')) return 'warn'
  return /入库成功|接收成功/.test(line) ? 'ok' : ''
}
function search(){ keyword.value=(draft.value||'').trim(); load() }
function clearSearch(){ draft.value=''; search() }
function changeFile(){ live.value=false; path.value=''; rows.value=[]; updated.value=''; load() }
async function load(){
  controller?.abort()
  controller=new AbortController()
  const signal=controller.signal
  loading.value=true
  try{
    const {data}=await receiptLogs({backup:backup.value,limit:limit.value,q:keyword.value,failed:failed.value},signal)
    if(signal.aborted) return
    path.value=data.path
    rows.value=data.lines
    updated.value=new Date().toLocaleTimeString('zh-CN',{timeZone:'Asia/Shanghai',hour12:false})
    error.value=''
  }catch(e){
    if(signal.aborted) return
    rows.value=[]
    updated.value=''
    error.value=e.response?.data?.detail||'读取失败，请检查 SCC 服务连接'
  }finally{
    if(!signal.aborted) loading.value=false
  }
}
onMounted(()=>{
  load()
  timer=setInterval(()=>{if(live.value&&!loading.value&&!document.hidden) load()},5000)
})
onBeforeUnmount(()=>{clearInterval(timer);controller?.abort()})
</script>

<style scoped>
.receipts{overflow-wrap:anywhere}
h2{margin:0 0 4px}
.meta{display:flex;justify-content:space-between;flex-wrap:wrap;margin:16px 0 10px;color:#64748b;font-size:13px}
.console{max-height:65vh;overflow:auto;background:#101b2b;color:#cbdaec;border-radius:8px;font:13px/1.65 ui-monospace,monospace}
.console div{padding:9px 14px;border-bottom:1px solid #253349;white-space:pre-wrap}
.console div:hover{background:#1c2c42}
.console .receipt-line{display:flex;justify-content:space-between;align-items:center;gap:12px}
.receipt-line span{white-space:pre-wrap;min-width:0}
.body-detail{white-space:pre-wrap;overflow-wrap:anywhere;max-height:65vh;overflow:auto;padding:14px;background:#101b2b;color:#cbdaec;border-radius:6px;font:13px/1.6 ui-monospace,monospace}
.ok{color:#8be5c2}.warn{color:#ffce79}.error{color:#ffa6a6;background:#321e2b}
</style>
