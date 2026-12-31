<template>
  <main class="inventory">
    <header><h2>{{titles[view]}}</h2>
      <n-space v-if="!mde">
        <n-button @click="load()" :loading="busy">刷新</n-button>
        <n-popconfirm v-if="view==='events'" positive-text="确认清空" negative-text="取消" @positive-click="clearEvents">
          <template #trigger>
            <n-button type="error" secondary :loading="clearing" :disabled="busy||!total">一键清空</n-button>
          </template>
          <div style="max-width:320px">清空所有分页的资产变更记录？包括当前筛选范围外的记录。<br>仅清空列表，保留资产、历史 IP 和 DR 确认记录。后续变更会继续显示。</div>
        </n-popconfirm>
        <n-button v-if="assets" @click="openColumns" :disabled="busy">列设置</n-button>
        <n-button v-if="assets" @click="download(true)" :disabled="busy||!total">导出显示列</n-button>
        <n-button v-if="assets" @click="download()" :disabled="busy||!total">导出全部列</n-button>
        <n-button v-if="raw" @click="download()" :disabled="busy||!total">导出 Excel</n-button>
      </n-space>
    </header>
    <template v-if="raw">
      <n-tabs v-model:value="source" type="line">
        <n-tab v-for="s in sources" :name="s" :key="s">{{s}}</n-tab>
      </n-tabs>
      <section>
        <n-space align="center">
          <strong>{{source}}</strong><span>最近更新 {{last?.stamp || '尚未更新'}}</span>
          <n-tag v-for="(count,k) in last?.stats" :key="k" :bordered="false">{{k}} {{count}}</n-tag>
        </n-space>
        <template v-if="!mde">
          <p>支持 Excel（首个工作表）和 CSV（UTF-8、GBK），第一行为表头。全量导入后，缺失的记录将标记为该来源下线。</p>
          <input ref="picker" hidden type="file" accept=".xlsx,.xls,.csv,text/csv" @change="upload">
          <n-button type="primary" :loading="uploading" @click="picker.click()">全量导入 Excel / CSV</n-button>
        </template>
      </section>
      <MDEAssets v-if="mde" @updated="load()"/>
    </template>
    <section v-if="!mde">
      <n-space v-if="assets" class="filters">
        <n-select v-for="(options,k) in choices" :key="k" v-model:value="filters[k]"
          multiple clearable filterable :placeholder="labels[k]" :options="options.map(value=>({value,label:value}))"
          style="width:180px" :max-tag-count="1"/>
        <n-input v-model:value="filters.project" clearable placeholder="项目" style="width:180px"/>
        <n-input v-model:value="filters.owner" clearable placeholder="负责人" style="width:180px"/>
        <n-date-picker v-model:formatted-value="filters.range" type="datetimerange" clearable
          value-format="yyyy-MM-dd HH:mm:ss" start-placeholder="更新开始" end-placeholder="更新结束"/>
      </n-space>
      <n-space align="center" class="filters">
        <n-input v-model:value="keyword" clearable @keyup.enter="search" style="width:min(370px,68vw)"
          :placeholder="assets?'搜索名称、当前或历史 IP、域名、账号等':'搜索本列表'"/>
        <n-button type="primary" @click="search">查询</n-button>
        <n-button @click="reset">重置</n-button>
        <span>共 {{total}} 条</span>
        <small v-if="assets">点击 IP 查看字段变更，详情可查看各来源原始记录</small>
      </n-space>
      <n-space v-if="pending" align="center" class="filters">
        <span>已选 {{selected.length}} 条</span>
        <n-popconfirm positive-text="确认" negative-text="取消" v-for="action in ['DR切换','DR回切','普通变更']" :key="action" @positive-click="decide(action)">
          <template #trigger><n-button :disabled="!selected.length||busy">{{action}}</n-button></template>
          确认将所选 {{selected.length}} 条记录标为「{{action}}」？
        </n-popconfirm>
        <small>当前 IP 已更新。可暂不处理，同一设备请先确认较早的变更。</small>
      </n-space>
      <n-alert v-if="error" type="error">{{error}}</n-alert>
      <n-data-table :columns="columns" :data="rows" :row-key="r=>raw?r._rid:assets?r.bucket:r.id"
        v-model:checked-row-keys="selected" :loading="busy" size="small" striped
        :scroll-x="columns.reduce((n,c)=>n+c.width,0)" :max-height="'59vh'"/>
      <n-pagination v-model:page="page" :page-size="size" :item-count="total" show-size-picker
        :page-sizes="[20,50,100,200,500]" @update:page="p=>load(p)" @update:page-size="s=>{size=s;search()}"/>
    </section>
    <n-drawer v-model:show="editing" width="min(540px,96vw)">
      <n-drawer-content title="列设置" closable>
        <n-input v-model:value="fieldQuery" clearable placeholder="搜索列名或原始字段，如 CPU、部门、DeviceId"/>
        <n-space align="center" style="margin:14px 0">
          <n-button size="small" @click="draftVisible=[...draftOrder]">全选</n-button>
          <n-button size="small" @click="draftVisible=[]">清空</n-button>
          <n-button size="small" @click="defaults">恢复默认</n-button>
          <span>已选 {{draftVisible.length}} / {{draftOrder.length}}</span>
        </n-space>
        <small>勾选要显示的列，拖动或点击箭头调整顺序。设置保存在当前浏览器。</small>
        <n-checkbox-group v-model:value="draftVisible">
          <div v-for="k in matching" :key="k" class="option" draggable="true"
               @dragstart="dragKey=k" @dragend="dragKey=''" @dragover.prevent @drop.prevent="move(dragKey,k)">
            <span aria-hidden="true">⠿</span>
            <n-checkbox :value="k">{{catalog[k]}}</n-checkbox>
            <small>{{origin(k)}}</small>
            <n-button size="tiny" :disabled="k===draftOrder[0]" aria-label="上移" @click="move(k,draftOrder[draftOrder.indexOf(k)-1])">↑</n-button>
            <n-button size="tiny" :disabled="k===draftOrder.at(-1)" aria-label="下移" @click="move(k,draftOrder[draftOrder.indexOf(k)+1])">↓</n-button>
          </div>
        </n-checkbox-group>
        <p v-if="!matching.length">未找到匹配的列</p>
        <template #footer>
          <n-space>
            <n-button @click="editing=false">取消</n-button>
            <n-button type="primary" :disabled="!draftVisible.length" @click="saveColumns">保存列设置</n-button>
          </n-space>
        </template>
      </n-drawer-content>
    </n-drawer>
    <n-drawer v-model:show="historyOpen" width="min(780px,96vw)">
      <n-drawer-content :title="'IP 变更记录 · '+historyIp" closable>
        <n-alert v-if="historyError" type="error">{{historyError}}</n-alert>
        <p v-else-if="historyLoading">正在读取变更记录…</p>
        <p v-else-if="!historyTotal">暂无变更。首次记录作为基准，仅显示后续发生变化的字段。</p>
        <template v-else>
          <p>共 {{historyTotal}} 次变更 · 北京时间，最新在前</p>
          <article v-for="event in historyRows" :key="event.id" class="delta">
            <n-space align="center"><strong>{{event.stamp}}</strong><n-tag size="small">{{event.source}}</n-tag></n-space>
            <table>
              <thead><tr><th>变更字段</th><th>变更前</th><th>变更后</th></tr></thead>
              <tbody><tr v-for="(pair,field) in event.changes" :key="field">
                <td>{{field}}</td><td>{{display(pair[0])||'（空）'}}</td><td>{{display(pair[1])||'（空）'}}</td>
              </tr></tbody>
            </table>
          </article>
          <n-pagination v-if="historyTotal>20" :page="historyPage" :page-size="20" :item-count="historyTotal"
            @update:page="p=>openHistory(historyIp,p)"/>
        </template>
      </n-drawer-content>
    </n-drawer>
    <n-drawer v-model:show="show" width="min(760px,96vw)">
      <n-drawer-content :title="detailTitle" closable>
        <template v-if="detail">
          <h3 v-if="detailIps.length">按 IP 查看字段变更</h3>
          <n-space><n-button v-for="ip in detailIps" :key="ip" size="small" @click="openHistory(ip)">{{ip}}</n-button></n-space>
          <h3>设备地址变更历史</h3>
          <p v-if="!detail.ips.length">暂无变更</p>
          <p v-for="(item,i) in detail.ips" :key="i">{{item[0]}} · {{item[1]}} · {{item[2]}} → {{item[3]}} · {{item[4]}}</p>
          <div v-for="(r,i) in detail.rows" :key="i">
            <h3>{{r.source}} · #{{r.asset_id}} · {{r.active?'在册':'已下线'}} · {{r.stamp}}</h3>
            <dl><template v-for="(v,k) in r.raw" :key="k"><dt>{{k}}</dt><dd>{{display(v)}}</dd></template></dl>
          </div>
        </template>
        <dl v-else><template v-for="(v,k) in changes" :key="k"><dt>{{k}}</dt><dd>{{display(v[0])}} → {{display(v[1])}}</dd></template></dl>
      </n-drawer-content>
    </n-drawer>
  </main>
</template>
<script setup>
import {computed,ref,watch,h} from 'vue'
import {NCheckbox,NCheckboxGroup,NAlert,NButton,NDataTable,NDatePicker,NDrawer,NDrawerContent,NInput,NPagination,NPopconfirm,NSelect,NSpace,NTab,NTabs,NTag,useMessage} from 'naive-ui'
import MDEAssets from './MDEAssets.vue'
import {api,metadata} from '../inventoryApi'
const props=defineProps({view:String})
const msg=useMessage(), titles={assets:'统一资产列表',pending:'IP 变更确认',events:'资产变更记录',raw:'数据来源管理'}
const assets=computed(()=>props.view==='assets'), raw=computed(()=>props.view==='raw'), pending=computed(()=>props.view==='pending')
const sources=['MDE','CN','Global','网络设备','FQDN'],source=ref('MDE'),mde=computed(()=>raw.value&&source.value==='MDE')
const info=ref({}),last=computed(()=>info.value.sources?.[source.value])
const filters=ref({}),keyword=ref(''),page=ref(1),size=ref(20),total=ref(0),rows=ref([]),selected=ref([])
const busy=ref(false),error=ref(''),picker=ref(),uploading=ref(false)
const detail=ref(),changes=ref({}),show=ref(false),detailTitle=ref('')
const labels={id:'ID',name:'设备名称 / 服务',sources:'数据来源',category:'资产类型',ips:'IP 地址',region:'区域',project:'项目',os:'操作系统',owner:'应用负责人',ops:'运维负责人',manager:'应用管理负责人',login:'登录账号',status:'资产状态',dr:'DR 状态',production:'原生产 IP',stamp:'更新时间',team:'团队',ports:'端口'}
const storageKey='scc.inventory.columns.v1'
const catalog=ref(labels),editing=ref(false),fieldQuery=ref(''),dragKey=ref('')
const draftOrder=ref([]),draftVisible=ref([]),saved=ref({})
try{saved.value=JSON.parse(localStorage.getItem(storageKey)||'{}')||{}}catch{}
const defaultOrder=computed(()=>[...new Set([...Object.keys(labels),...Object.keys(catalog.value)])])
const order=computed(()=>{
  const prior=Array.isArray(saved.value.order)?saved.value.order:[]
  return [...new Set([...prior,...defaultOrder.value])].filter(k=>Object.hasOwn(catalog.value,k))
})
const visible=computed(()=>{
  const chosen=Array.isArray(saved.value.visible)?saved.value.visible:Object.keys(labels)
  const keys=order.value.filter(k=>chosen.includes(k))
  return keys.length?keys:Object.keys(labels)
})
function origin(k){
  return {mde:'MDE',cloud:'CN / Global',net:'网络设备',service:'FQDN'}[k.split('_')[0]]||'通用'
}
const matching=computed(()=>draftOrder.value.filter(k=>
  [catalog.value[k],origin(k),k].join(' ').toLowerCase().includes(fieldQuery.value.trim().toLowerCase())))
function openColumns(){
  draftOrder.value=[...order.value]
  draftVisible.value=[...visible.value]
  fieldQuery.value=''
  editing.value=true
}
function defaults(){
  draftOrder.value=[...defaultOrder.value]
  draftVisible.value=Object.keys(labels)
  fieldQuery.value=''
}
function move(key,target){
  const list=draftOrder.value,from=list.indexOf(key),to=list.indexOf(target)
  if(from>=0&&to>=0&&from!==to)list.splice(to,0,...list.splice(from,1))
}
function saveColumns(){
  saved.value={order:[...draftOrder.value],visible:[...draftVisible.value]}
  editing.value=false
  try{localStorage.setItem(storageKey,JSON.stringify(saved.value))}
  catch{msg.warning('浏览器未允许保存，仅本次生效')}
}
const choices=computed(()=>({category:info.value.options?.category||[],sources,region:info.value.options?.region||[],status:['在线','关机','下线'],dr:['正常','灾备中','待确认']}))
const display=v=>Array.isArray(v)?v.join(', '):v==null||v===''?'—':String(v)
const err=e=>typeof e.response?.data?.detail==='string'?e.response.data.detail:e.message
const historyIp=ref(''),historyOpen=ref(false),historyPage=ref(1),historyTotal=ref(0)
const historyRows=ref([]),historyLoading=ref(false),historyError=ref('')
let historyRequest=0
async function openHistory(ip,page=1){
  const request=++historyRequest
  historyIp.value=ip
  historyLoading.value=true
  historyError.value=''
  historyOpen.value=true
  try{
    const {data}=await api.get('/ip-history',{params:{ip,page}})
    if(request!==historyRequest)return
    historyRows.value=data.rows
    historyTotal.value=data.total
    historyPage.value=page
  }catch(e){if(request===historyRequest)historyError.value=err(e)}
  finally{if(request===historyRequest)historyLoading.value=false}
}
const addressesFor=value=>(value||'').split(', ').filter(Boolean)
const detailIps=ref([])
function renderIps(value){
  const ips=addressesFor(value)
  return ips.length?h('div',{class:'ip-links'},ips.map(ip=>h(NButton,{
    text:true,type:'primary',title:'查看 '+ip+' 的变更记录',onClick:()=>openHistory(ip)
  },()=>ip))):'—'
}
const columns=computed(()=>{
  const fields=assets.value?Object.fromEntries(visible.value.map(k=>[k,catalog.value[k]])):raw.value?Object.fromEntries(Object.keys(rows.value[0]||{}).filter(k=>k!=='_rid').map(k=>[k,k])):
    {id:'ID',name:'设备名称',source:'数据来源',kind:'变更类型',before_ip:'原 IP',after_ip:'新 IP',stamp:'发现时间',decision:'处理结果',decided:'确认时间'}
  const cols=Object.entries(fields).filter(([k])=>!pending.value||!['decision','decided','kind'].includes(k)).map(([key,title])=>({
    key,title,width:key==='id'?85:key==='name'?235:190,resizable:true,minWidth:70,ellipsis:{tooltip:true},
    render:assets.value&&key==='ips'?r=>renderIps(r.ips):r=>display(r[key])
  }))
  if(pending.value)cols.unshift({type:'selection',width:48,fixed:'left'})
  if(!raw.value&&!pending.value)cols.push({key:'action',title:'操作',fixed:'right',width:86,render:r=>
    assets.value||r.changes!=='{}'?h(NButton,{text:true,type:'primary',onClick:()=>inspect(r)},()=>assets.value?'详情':'查看变更'):'—'})
  return cols
})
async function inspect(r){
  try{
    detailTitle.value=(r.name||'未命名')+' · #'+r.id
    detail.value=assets.value?(await api.get('/detail/'+r.id,{params:{bucket:r.bucket}})).data:null
    detailIps.value=[...new Set([...addressesFor(r.ips),...(detail.value?.ips||[]).flatMap(item=>[...addressesFor(item[2]),...addressesFor(item[3])])])]
    changes.value=JSON.parse(r.changes||'{}')
    show.value=true
  }catch(e){msg.error(err(e))}
}
let seq=0,applied={}
async function load(p=page.value){
  const request=++seq
  selected.value=[];busy.value=true;error.value=''
  try{
    const [meta,res]=await Promise.all([metadata(),mde.value?null:api.get('/list',{params:{...applied,page:p,size:size.value}})])
    if(request!==seq)return
    info.value=meta
    if(res?.data.columns)catalog.value=res.data.columns
    if(res){rows.value=res.data.rows;total.value=res.data.total;page.value=p}
  }catch(e){if(request===seq){error.value=err(e);rows.value=[];total.value=0;msg.error(error.value)}}
  finally{if(request===seq)busy.value=false}
}
function search(){
  applied={view:props.view,source:source.value,keyword:keyword.value,filters:JSON.stringify(filters.value)}
  return load(1)
}
function reset(){
  filters.value={};keyword.value='';show.value=false;rows.value=[];total.value=0
  return search()
}
watch([()=>props.view,source],()=>{size.value=20;reset()},{immediate:true})
async function upload(e){
  const file=e.target.files[0], target=source.value
  e.target.value=''
  if(!file||!window.confirm('确认用 '+file.name+' 全量更新 '+target+'？缺失记录将标记下线。'))return
  uploading.value=true
  try{
    const data=new FormData()
    data.append('file',file)
    await api.post('/import/'+target,data)
    msg.success(target+' 导入成功')
    await reset()
  }catch(e){msg.error(err(e),{duration:7000})}
  finally{uploading.value=false}
}
const clearing=ref(false)
async function clearEvents(){
  if(clearing.value||props.view!=='events')return
  clearing.value=true
  try{
    const {data}=await api.post('/events/clear')
    msg.success('已清空 '+data.count+' 条资产变更记录')
    if(props.view==='events')await reset()
  }catch(e){msg.error(err(e))}
  finally{clearing.value=false}
}
async function decide(action){
  busy.value=true
  try{
    await api.post('/confirm',{action,ids:selected.value})
    msg.success('确认成功')
    await search()
  }catch(e){msg.error(err(e))}
  finally{busy.value=false}
}
async function download(onlyVisible=false){
  try{
    const res=await api.get('/list',{params:{...applied,export:true,visible:onlyVisible?visible.value.join(","):undefined},responseType:'blob'})
    const a=document.createElement('a')
    a.href=URL.createObjectURL(res.data);a.download=(raw.value?source.value:titles[props.view])+'.xlsx'
    a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)
  }catch(e){msg.error(err(e))}
}
</script>
<style scoped>
.inventory :deep(.ip-links){display:flex;gap:6px 12px;flex-wrap:wrap;white-space:normal}
.delta{margin:18px 0 24px}
.delta table{margin-top:8px;border-collapse:collapse;width:100%;table-layout:fixed;overflow-wrap:anywhere}
.delta th,.delta td{text-align:left;padding:8px;border-bottom:1px solid #e1e8ee;white-space:pre-wrap}
.delta th{background:#f2f6fa}
.delta th:first-child{width:25%}
.delta td:last-child{color:#08784f}
.inventory{padding:18px;min-width:0;color:#23354a}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
h2{margin:0;font-size:21px}
section{padding:18px;background:white;border:1px solid #e1e8ee;border-radius:10px;margin:16px 0}
.filters{margin-bottom:14px}
.n-pagination{margin-top:16px;overflow:auto}
dl{display:grid;grid-template-columns:34% 1fr;overflow-wrap:anywhere}
dt,dd{margin:0;padding:8px;border-bottom:1px solid #e7edf3}
dt{background:#f2f6fa}
.option{display:flex;align-items:center;gap:9px;min-height:42px;border-bottom:1px solid #edf0f3;cursor:grab}
.option:hover{background:#f2f8ff}
.option small{margin-left:auto}
.option>span{color:#8a98a9}
small,p{color:#65758a}
</style>
