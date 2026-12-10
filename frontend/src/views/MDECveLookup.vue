<template>
<div class="page">
  <n-space justify="space-between" align="center" style="margin-bottom:14px">
    <h2>MDE CVE 查询</h2>
    <n-button @click="$router.push('/mde-settings')">MDE 系统配置</n-button>
  </n-space>
  <n-card title="查询受影响资产">
    <n-space align="center">
      <n-input v-model:value="cve" placeholder="输入 CVE，例如 CVE-2026-142748" style="width:min(430px,68vw)" @keyup.enter="lookup"/>
      <n-button type="primary" :loading="loading" :disabled="!cve.trim()" @click="lookup">查询</n-button>
    </n-space>
    <n-text depth="3" style="display:block;margin-top:12px">只获取前 10 台受影响设备，另行统计全部受影响设备总数。不会扫描设备或修改 MDE 数据。</n-text>
  </n-card>
  <n-card title="查询结果" style="margin-top:16px">
    <n-spin :show="loading">
      <n-alert v-if="error" type="error" style="margin-bottom:12px">{{error}}</n-alert>
      <template v-if="result">
        <n-space align="center" style="margin-bottom:12px" :wrap="true">
          <n-tag type="info">{{result.cve}}</n-tag>
          <n-tag :type="result.total>0?'warning':'default'">{{result.total>0?'发现受影响设备':'当前未检测到受影响设备'}}</n-tag>
          <n-statistic label="受影响设备总数" :value="result.total"/>
          <n-statistic label="当前展示" :value="result.rows.length"/>
        </n-space>
        <n-alert type="info" style="margin-bottom:14px">{{result.notice}}</n-alert>
        <n-data-table v-if="result.rows.length" :columns="columns" :data="result.rows" :pagination="false" :scroll-x="1500" :max-height="520" striped size="small" :row-key="r=>r.DeviceId"/>
        <n-empty v-else description="MDE 当前没有返回该 CVE 的受影响设备记录"/>
        <n-text v-if="result.total>10" depth="3" style="display:block;margin-top:12px">仅展示按设备名称排序的前 10 台；共 {{result.total}} 台。</n-text>
      </template>
      <n-empty v-else-if="!error && !loading" description="输入 CVE 编号开始查询"/>
    </n-spin>
  </n-card>
</div>
</template>
<script setup>
import {ref,h} from 'vue'
import axios from 'axios'
import {NAlert,NButton,NCard,NDataTable,NEmpty,NInput,NSpace,NSpin,NStatistic,NTag,NText} from 'naive-ui'

const cve=ref(''),loading=ref(false),error=ref(''),result=ref(null)
const api=axios.create({baseURL:'/api/v1/mde',timeout:200000})
api.interceptors.request.use(config=>{
  config.headers.Authorization='Bearer '+(localStorage.getItem('token')||'')
  return config
})
const field=v=>v==null||v===''?'—':String(v)
const columns=[
  {title:'设备名称',key:'DeviceName',minWidth:175,ellipsis:{tooltip:true},render:r=>field(r.DeviceName)},
  {title:'Device ID',key:'DeviceId',minWidth:190,ellipsis:{tooltip:true},render:r=>field(r.DeviceId)},
  {title:'Region',key:'Region',minWidth:120,ellipsis:{tooltip:true},render:r=>field(r.Region)},
  {title:'系统',key:'OSPlatform',width:135,render:r=>field(r.OSPlatform)},
  {title:'软件厂商',key:'SoftwareVendor',width:150,ellipsis:{tooltip:true},render:r=>field(r.SoftwareVendor)},
  {title:'受影响软件',key:'SoftwareName',minWidth:170,ellipsis:{tooltip:true},render:r=>field(r.SoftwareName)},
  {title:'软件版本',key:'SoftwareVersion',width:145,ellipsis:{tooltip:true},render:r=>field(r.SoftwareVersion)},
  {title:'漏洞等级',key:'VulnerabilitySeverityLevel',width:115,render:r=>{
    const value=field(r.VulnerabilitySeverityLevel)
    const type=/critical/i.test(value)?'error':/high/i.test(value)?'warning':'default'
    return h(NTag,{type,size:'small'},()=>value)
  }},
  {title:'建议安全更新',key:'RecommendedSecurityUpdate',minWidth:220,ellipsis:{tooltip:true},render:r=>field(r.RecommendedSecurityUpdate)}
]
async function lookup(){
  if(loading.value)return
  const text=cve.value.trim().toUpperCase()
  if(!/^CVE-\d{4}-\d{4,}$/.test(text)){
    error.value='请输入正确的 CVE 编号，例如 CVE-2026-142748'
    result.value=null
    return
  }
  loading.value=true
  error.value=''
  result.value=null
  try{
    const response=await api.post('/cve-lookup',{cve:text})
    result.value=response.data.data
  }catch(e){
    error.value=typeof e.response?.data?.detail==='string'?e.response.data.detail:e.message
  }finally{
    loading.value=false
  }
}
</script>
<style scoped>
.page{box-sizing:border-box;max-width:100%;padding:18px 16px 32px;min-width:0}
h2{margin:0}
</style>