<template>
  <div style="padding:24px;max-width:1500px;margin:auto">
    <n-space justify="space-between" align="center">
      <h2>文章推送</h2>
      <n-button @click="load">刷新</n-button>
    </n-space>
    <n-card size="small">
      <n-space align="center">
        <n-input v-model:value="keyword" placeholder="搜索文章标题、来源或链接" clearable style="width:320px" @keyup.enter="search"/>
        <n-select v-model:value="status" :options="statusOptions" style="width:150px" @update:value="search"/>
        <n-button type="primary" @click="search">查询</n-button>
      </n-space>
      <n-data-table style="margin-top:16px" :columns="columns" :data="rows" :loading="loading"
        :pagination="false" :row-key="r=>r.id" :scroll-x="1110"/>
      <n-space justify="space-between" align="center" style="margin-top:14px">
        <n-text depth="3">共 {{total}} 条文章</n-text>
        <n-pagination v-model:page="page" :page-size="size" :item-count="total" show-quick-jumper @update:page="load"/>
      </n-space>
    </n-card>
    <n-modal v-model:show="visible" preset="card" title="文章详情" style="width:min(900px,94vw);max-height:90vh;overflow:auto">
      <template v-if="selected">
        <n-descriptions :column="1" bordered label-placement="left">
          <n-descriptions-item label="标题">{{selected.title}}</n-descriptions-item>
          <n-descriptions-item label="来源">{{selected.source||'—'}}</n-descriptions-item>
          <n-descriptions-item label="发布时间">{{bj(selected.disclosure)}}</n-descriptions-item>
          <n-descriptions-item label="推送状态">{{label(selected)}}</n-descriptions-item>
          <n-descriptions-item v-if="selected.confirmed_at" label="确认时间">{{bj(selected.confirmed_at)}}</n-descriptions-item>
          <n-descriptions-item label="推送时间">{{bj(selected.wecom_sent_at)}}</n-descriptions-item>
          <n-descriptions-item v-if="selected.last_error" label="最近推送错误">{{selected.last_error}}</n-descriptions-item>
          <n-descriptions-item label="原文"><a v-if="safeURL(selected.url)" :href="selected.url" target="_blank" rel="noopener noreferrer">{{selected.url}}</a><span v-else>{{selected.url||'未提供 URL'}}</span></n-descriptions-item>
        </n-descriptions>
        <h3>文章内容</h3>
        <div style="white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.65">{{selected.description||'—'}}</div>
        <template v-if="selected.solutions"><h3>解决方案</h3><div style="white-space:pre-wrap;overflow-wrap:anywhere">{{selected.solutions}}</div></template>
        <n-space v-if="canConfirm(selected)" justify="end" style="margin-top:16px">
          <n-button type="primary" :loading="confirming===selected.id" @click="confirm(selected)">确认推送</n-button>
        </n-space>
      </template>
    </n-modal>
  </div>
</template>
<script setup>
import {h, ref, onMounted} from 'vue'
import axios from 'axios'
import {NButton, NTag, NTooltip, NSpace, NCard, NInput, NSelect, NDataTable, NText, NPagination, NModal, NDescriptions, NDescriptionsItem, useMessage} from 'naive-ui'
const msg=useMessage(), rows=ref([]), loading=ref(false), page=ref(1), size=20, total=ref(0)
const keyword=ref(''),status=ref(''),visible=ref(false),selected=ref(null)
const confirming=ref(null)
const statusOptions=[{label:'全部状态',value:''},{label:'待确认',value:'pending'},{label:'等待推送',value:'queued'},{label:'已推送',value:'sent'},{label:'未推送',value:'unsent'},{label:'历史未确认',value:'unknown'}]
function bj(value){
  if(!value)return '—'
  const t=new Date(/^[0-9]{4}-.*(?:Z|[+-][0-9]{2}:?[0-9]{2})$/i.test(value)?value:
    /T[0-9]/.test(value)?value+'Z':value)
  if(Number.isNaN(t.getTime()))return value
  return new Intl.DateTimeFormat('sv-SE',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}).format(t)
}
const safeURL=url=>/^https?:\/\//i.test(url||'')
const label=r=>r.wecom_sent===true?'已推送':r.confirmation_status==='pending'?'待确认':r.confirmation_status==='queued'?'等待推送':r.wecom_sent===null?'历史未确认':'未推送'
const canConfirm=r=>r&&r.wecom_sent!==true&&r.confirmation_status==='pending'&&!r.url
const tagType=r=>r.wecom_sent===true?'success':r.confirmation_status==='queued'?'info':r.confirmation_status==='pending'?'warning':r.wecom_sent===null?'default':'error'
function detail(row){selected.value=row;visible.value=true}
const columns=[
  {title:'文章标题',key:'title',minWidth:300,ellipsis:{tooltip:true},render:r=>h(NButton,{text:true,type:'primary',onClick:()=>detail(r)},()=>r.title)},
  {title:'来源',key:'source',width:150,ellipsis:{tooltip:true}},
  {title:'发布时间',key:'disclosure',width:185,render:r=>bj(r.disclosure)},
  {title:'采集时间',key:'first_seen',width:185,render:r=>bj(r.first_seen)},
  {title:'推送状态',key:'wecom_sent',width:130,render:r=>h(NTooltip,{},{
    trigger:()=>h(NTag,{type:tagType(r)},()=>label(r)),
    default:()=>r.wecom_sent===true?bj(r.wecom_sent_at):r.last_error||label(r)})},
  {title:'操作',key:'action',width:190,render:r=>h(NSpace,{size:10,wrap:false},()=>[h(NButton,{text:true,type:'primary',onClick:()=>detail(r)},()=> '查看详情'),canConfirm(r)?h(NButton,{size:'small',type:'primary',loading:confirming.value===r.id,onClick:()=>confirm(r)},()=> '确认推送'):null])}
]
async function load(){
  loading.value=true
  try{
    const {data}=await axios.get('/api/v1/articles',{params:{page:page.value,size,q:keyword.value,status:status.value},headers:{Authorization:'Bearer '+(localStorage.getItem('token')||'')}})
    rows.value=data.data.list;total.value=data.data.total
  }catch(e){msg.error('读取文章失败：'+(e.response?.data?.detail||e.message))}
  finally{loading.value=false}
}
async function confirm(row){
  if(!canConfirm(row)||confirming.value!==null)return
  confirming.value=row.id
  try{
    await axios.post('/api/v1/articles/'+row.id+'/confirm',{},{
      headers:{Authorization:'Bearer '+(localStorage.getItem('token')||'')}})
    if(selected.value?.id===row.id)selected.value={...selected.value,confirmation_status:'queued'}
    msg.success('已确认，等待下一次文章合并推送')
    await load()
  }catch(e){msg.error('确认失败：'+(e.response?.data?.detail||e.message))}
  finally{confirming.value=null}
}
function search(){page.value=1;load()}
onMounted(load)
</script>
