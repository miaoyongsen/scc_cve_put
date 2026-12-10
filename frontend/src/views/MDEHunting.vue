<template>
<div class="page">
  <n-space justify="space-between" align="center">
    <h2>MDE 高级查询</h2>
    <n-button @click="$router.push('/mde-settings')">MDE 系统配置</n-button>
  </n-space>
  <n-card>
    <n-space justify="space-between" align="center" style="margin-bottom:12px">
      <n-text strong>KQL 查询语句</n-text>
      <n-space>
        <n-button size="small" @click="query=example">填入示例</n-button>
        <n-button type="primary" :loading="running" :disabled="!query.trim()" @click="execute">执行查询</n-button>
      </n-space>
    </n-space>
    <n-input v-model:value="query" type="textarea" :autosize="{minRows:9,maxRows:24}" placeholder="输入 MDE Advanced Hunting KQL，例如 DeviceInfo | take 10" class="query-editor"/>
    <n-text depth="3" style="display:block;margin-top:8px">按 MDE 系统配置中保存的接口执行 KQL（支持旧版 Defender 与 Microsoft Graph）。复杂查询请使用 take 或 limit 控制行数。</n-text>
  </n-card>
  <n-card title="查询结果" style="margin-top:16px">
    <template #header-extra>
      <n-space align="center">
        <n-text depth="3">{{ran?'返回 '+rows.length+' 行 / '+columns.length+' 列':'尚未执行查询'}}</n-text>
        <n-button v-if="ran" :disabled="!rows.length" size="small" @click="downloadCsv">导出 CSV</n-button>
      </n-space>
    </template>
    <n-alert v-if="error" type="error" style="margin-bottom:14px">{{error}}</n-alert>
    <n-spin :show="running">
      <n-data-table v-if="columns.length" :columns="tableColumns" :data="rows" :pagination="{pageSize:20,showSizePicker:true,pageSizes:[10,20,50,100]}" :max-height="620" :scroll-x="Math.max(850,columns.length*190)" :row-key="(_,i)=>i" size="small" striped/>
      <n-empty v-else :description="ran?'查询成功，没有返回数据':'输入 KQL 并点击执行查询'"/>
    </n-spin>
  </n-card>
</div>
</template>
<script setup>
import {computed,ref,h} from 'vue'
import axios from 'axios'
import {NAlert,NButton,NCard,NDataTable,NEmpty,NInput,NSpace,NSpin,NText,useMessage} from 'naive-ui'
const msg=useMessage()
const example='DeviceInfo\n| project Timestamp, DeviceName, DeviceId, OSPlatform\n| take 20'
const query=ref(example),running=ref(false),ran=ref(false),error=ref(''),rows=ref([]),columns=ref([])
const http=axios.create({baseURL:'/api/v1/mde',timeout:200000})
http.interceptors.request.use(c=>{c.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return c})
const display=v=>v==null?'':typeof v==='object'?JSON.stringify(v):String(v)
const tableColumns=computed(()=>columns.value.map(c=>({
  title:c.name,key:c.name,minWidth:150,ellipsis:{tooltip:true},
  render:r=>h('span',{style:{whiteSpace:'pre-wrap',overflowWrap:'anywhere'}},display(r[c.name]))
})))
async function execute(){
  if(!query.value.trim()||running.value)return
  running.value=true;error.value='';ran.value=false;rows.value=[];columns.value=[]
  try{
    const d=(await http.post('/query',{query:query.value})).data.data
    rows.value=Array.isArray(d.rows)?d.rows:[]
    columns.value=(Array.isArray(d.schema)?d.schema:[]).map(c=>({name:c.name||c.Name,type:c.type||c.Type})).filter(c=>c.name)
    if(!columns.value.length&&rows.value.length)columns.value=Object.keys(rows.value[0]).map(name=>({name}))
    ran.value=true
    msg.success('查询完成，返回 '+rows.value.length+' 行')
  }catch(e){
    const d=e.response?.data?.detail
    error.value=typeof d==='string'?d:e.message
  }finally{running.value=false}
}
function downloadCsv(){
  if(!rows.value.length)return
  const escapeCsv=value=>'"'+display(value).replace(/"/g,'""')+'"'
  const lines=[columns.value.map(c=>escapeCsv(c.name)).join(','),
    ...rows.value.map(r=>columns.value.map(c=>escapeCsv(r[c.name])).join(','))]
  const blob=new Blob(['\uFEFF'+lines.join('\r\n')],{type:'text/csv;charset=utf-8'})
  const url=URL.createObjectURL(blob),a=document.createElement('a')
  a.href=url;a.download='mde_hunting_'+new Date().toISOString().slice(0,10)+'.csv'
  document.body.appendChild(a);a.click();a.remove()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}
</script>
<style scoped>
.page{box-sizing:border-box;margin:18px auto;padding:0 16px 32px;min-width:0}
h2{margin:0}
.query-editor :deep(textarea){font-family:ui-monospace,SFMono-Regular,Consolas,monospace;line-height:1.6}
</style>