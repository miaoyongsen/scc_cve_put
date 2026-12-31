<template>
  <div class="page">
    <n-space justify="space-between" align="center" style="margin-bottom:14px">
      <h2>MDE 资产缓存</h2>
      <n-space>
        <n-button @click="$router.push('/mde-settings')">MDE 系统配置</n-button>
        <n-button type="primary" :loading="refreshing" :disabled="loading || !configured" @click="refresh">更新缓存</n-button>
      </n-space>
    </n-space>
    <n-card>
      <n-space align="center" :wrap="true" style="margin-bottom:12px">
        <n-statistic label="资产总数" :value="total"/>
        <n-statistic label="匹配数量" :value="filteredTotal"/>
        <n-text>缓存更新时间（北京时间）：{{updatedAt || '尚未更新'}}</n-text>
      </n-space>
      <n-alert v-if="!configured && !loading" type="warning" style="margin-bottom:12px">请先在 MDE 系统配置中保存资产梳理 KQL。</n-alert>
      <n-alert v-if="classificationPending" type="info" style="margin-bottom:12px">旧版本缓存尚未保存资产类型，请在 资产类型正则匹配规则页面保存一次规则，无需重新拉取 MDE 数据。</n-alert>
      <n-alert v-if="error" type="error" style="margin-bottom:12px">{{error}}</n-alert>
      <div class="asset-filters">
        <div v-for="item in filterFields" :key="item.key" class="filter-field">
          <label>{{item.label}}</label>
          <n-select v-if="!item.inputOnly && (item.multiple || filterOptions[item.key]?.length)" v-model:value="filters[item.key]" :options="filterOptions[item.key]||[]" :multiple="!!item.multiple" filterable tag clearable :placeholder="'选择或输入'+item.label"/>
          <n-input v-else :value="filters[item.key]||''" @update:value="value=>filters[item.key]=value" clearable :placeholder="'输入'+item.label" @keyup.enter="search"/>
        </div>
        <div class="filter-field time-filter">
          <label>最近上报时间（北京时间）</label>
          <n-date-picker v-model:formatted-value="lastSeenRange" type="datetimerange" format="yyyy-MM-dd HH:mm:ss" value-format="yyyy-MM-dd HH:mm:ss" clearable start-placeholder="开始时间" end-placeholder="结束时间"/>
        </div>
      </div>
      <n-space align="center" style="margin-bottom:14px">
        <n-input v-model:value="keyword" clearable placeholder="搜索设备名称、类型、组、IP、用户等" style="width:min(360px,65vw)" @keyup.enter="search"/>
        <n-button :loading="loading" @click="search">查询</n-button>
        <n-button @click="reset">重置</n-button>
        <n-button :loading="exporting" :disabled="loading || refreshing || !updatedAt || !!error" @click="exportFile">导出 Excel</n-button>
        <n-text depth="3">查询仅使用本地缓存</n-text>
      </n-space>
      <n-data-table :columns="columns" :data="rows" :loading="loading" :pagination="false" :scroll-x="2810" :max-height="650" striped size="small" :row-key="r=>r.DeviceId">
        <template #empty>
          <n-empty :description="updatedAt ? '没有匹配的资产' : '尚无资产缓存，请点击更新缓存'"/>
        </template>
      </n-data-table>
      <n-space justify="end" style="margin-top:16px">
        <n-pagination :page="page" :page-size="pageSize" :item-count="filteredTotal" show-size-picker :page-sizes="[20,50,100,200,500]" :disabled="loading" @update:page="changePage" @update:page-size="changeSize"/>
      </n-space>
    </n-card>
  </div>
</template>
<script setup>
const emit=defineEmits(['updated'])
import { ref, h, onMounted } from 'vue'
import axios from 'axios'
import { NAlert, NButton, NCard, NDataTable, NDatePicker, NEmpty, NInput, NPagination, NSelect, NSpace, NStatistic, NTag, NText, useMessage } from 'naive-ui'

const http=axios.create({baseURL:'/api/v1/mde',timeout:240000,paramsSerializer:{indexes:null}})
http.interceptors.request.use(c=>{c.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return c})
const msg=useMessage()
const rows=ref([]),total=ref(0),filteredTotal=ref(0),page=ref(1),pageSize=ref(50)
const updatedAt=ref(''),configured=ref(false),keyword=ref(''),activeKeyword=ref(''),classificationPending=ref(false)
const loading=ref(false),refreshing=ref(false),exporting=ref(false),error=ref('')
const filterFields=[
  {key:'asset_type',label:'资产类型',multiple:true},
  {key:'machine_group',label:'设备组',multiple:true},
  {key:'login_name',label:'登录账号',inputOnly:true},
  {key:'sensor_health_state',label:'传感器健康状态'}
]
const emptyFilters=()=>Object.fromEntries(filterFields.map(item=>[item.key,item.multiple?[]:null]))
const filters=ref(emptyFilters()),activeFilters=ref({}),filterOptions=ref({})
const lastSeenRange=ref(null)
const err=e=>typeof e.response?.data?.detail==='string'?e.response.data.detail:e.message
let requestId=0

function field(value){
  if(value==null||value==='')return '—'
  if(typeof value==='string' && value.startsWith('[')){
    try{const data=JSON.parse(value);if(Array.isArray(data))value=data}catch{}
  }
  if(Array.isArray(value))return value.length?value.join('、'):'—'
  if(typeof value==='object')return JSON.stringify(value)
  return String(value)
}
const plain=(title,key,width=160)=>({title,key,width,ellipsis:{tooltip:true},render:r=>field(r[key])})
const columns=[
  plain('设备名称','DeviceName',195),
  plain('资产类型','AssetType',160),
  plain('设备ID','DeviceId',200),
  plain('设备组','MachineGroup',145),
  plain('设备标签','DeviceManualTags',165),
  plain('本地IP','IPAddresses',150),
  plain('公网IP','PublicIP',150),
  plain('登录账号','LoginName',165),
  plain('用户姓名','AccountDisplayName',155),
  plain('所属部门','Department',165),
  {title:'传感器健康状态',key:'SensorHealthState',width:155,render:r=>h(NTag,{size:'small',type:String(r.SensorHealthState).toLowerCase()==='active'?'success':'default'},()=>field(r.SensorHealthState))},
  plain('最近上报时间','LastSeen',190),
  plain('操作系统','OSPlatform',155),
  plain('最频繁登录账号','MostLogin',220),
  plain('最少登录账号','LeastLogin',220),
  plain('最近登录账号','LatestLogin',220)
]
async function loadOptions(){
  try{
    const d=(await http.get('/assets/filter-options')).data.data
    filterOptions.value=Object.fromEntries(filterFields.filter(item=>!item.inputOnly).map(({key})=>[
      key,(d[key]||[]).map(value=>({label:value,value}))
    ]))
  }catch(e){msg.error('筛选选项加载失败：'+err(e))}
}
async function load(){
  const id=++requestId
  loading.value=true
  error.value=''
  try{
    const d=(await http.get('/assets',{params:{page:page.value,page_size:pageSize.value,keyword:activeKeyword.value,...activeFilters.value}})).data.data
    if(id!==requestId)return
    rows.value=d.rows
    total.value=d.total
    filteredTotal.value=d.filtered_total
    page.value=d.page
    updatedAt.value=d.updated_at
    configured.value=d.configured
    classificationPending.value=!!d.classification_pending
  }catch(e){if(id===requestId)error.value=err(e)}
  finally{if(id===requestId)loading.value=false}
}
function search(){
  activeKeyword.value=keyword.value
  activeFilters.value={...Object.fromEntries(Object.entries(filters.value).map(([key,value])=>[key,Array.isArray(value)?[...value]:value])),
    last_seen_start:lastSeenRange.value?.[0]||'',
    last_seen_end:lastSeenRange.value?.[1]||''
  }
  page.value=1
  load()
}
function reset(){
  keyword.value=''
  filters.value=emptyFilters()
  lastSeenRange.value=null
  search()
}
function changePage(value){page.value=value;load()}
function changeSize(value){pageSize.value=value;page.value=1;load()}
async function exportFile(){
  if(exporting.value||loading.value||refreshing.value)return
  exporting.value=true
  try{
    const r=await http.get('/assets/export',{
      params:{keyword:activeKeyword.value,...activeFilters.value},
      responseType:'blob'
    })
    const encoded=r.headers['content-disposition']?.match(/filename\*=UTF-8''([^;]+)/i)?.[1]
    const filename=encoded?decodeURIComponent(encoded):'资产梳理.xlsx'
    const url=URL.createObjectURL(r.data)
    const a=document.createElement('a')
    a.href=url
    a.download=filename
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(()=>URL.revokeObjectURL(url),1500)
    msg.success('Excel 导出完成')
  }catch(e){
    let message=err(e)
    if(e.response?.data instanceof Blob){
      try{const data=JSON.parse(await e.response.data.text());if(typeof data.detail==='string')message=data.detail}catch{}
    }
    msg.error('导出失败：'+message)
  }finally{exporting.value=false}
}
async function refresh(){
  if(refreshing.value||!configured.value)return
  refreshing.value=true
  error.value=''
  try{
    const d=(await http.post('/assets/refresh')).data.data
    page.value=1
    await Promise.all([load(),loadOptions()])
    emit('updated')
    msg.success('资产缓存已更新，共 '+d.total+' 台')
  }catch(e){error.value=err(e)+'；上次成功的缓存不会被覆盖。'}
  finally{refreshing.value=false}
}
onMounted(()=>{load();loadOptions()})
</script>
<style scoped>
.page{box-sizing:border-box;max-width:100%;padding:18px 16px 32px;min-width:0}
h2{margin:0}
.asset-filters{display:flex;flex-wrap:wrap;align-items:flex-end;gap:12px;margin-bottom:14px}
.filter-field{flex:1 1 175px;min-width:0;max-width:280px}
.filter-field label{display:block;margin-bottom:5px;font-size:13px;color:#526173}
.time-filter{flex:2 1 380px;max-width:460px}
@media(max-width:760px){.filter-field{max-width:none;flex-basis:calc(50% - 12px)}.time-filter{flex-basis:100%}}
</style>
