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
    <n-text depth="3" style="display:block;margin-top:12px">按当前 MDE 活跃设备统计受影响总数，只返回前 10 台明细；标签、IP、登录人员及北京时间最后上线时间一起展示。不会修改 MDE 数据。</n-text>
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
        <n-data-table v-if="result.rows.length" :columns="columns" :data="result.rows" :pagination="false" :scroll-x="2680" :max-height="520" striped size="small" :row-key="r=>r.DeviceId"/>
        <n-empty v-else description="MDE 当前没有返回该 CVE 的受影响设备记录"/>
        <n-text v-if="result.total>10" depth="3" style="display:block;margin-top:12px">仅展示按设备名称排序的前 10 台；共 {{result.total}} 台。</n-text>
      </template>
      <n-empty v-else-if="!error && !loading" description="输入 CVE 编号开始查询"/>
    </n-spin>
  </n-card>
</div>
</template>
<script setup>
import {ref,h,watch} from 'vue'
import {useRoute} from 'vue-router'
import axios from 'axios'
import {NAlert,NButton,NCard,NDataTable,NEmpty,NInput,NSpace,NSpin,NStatistic,NTag,NText} from 'naive-ui'

const cve=ref(''),loading=ref(false),error=ref(''),result=ref(null)
const route=useRoute()
watch(()=>route.query.cve, value=>{
  const code=typeof value==='string' ? value.trim().toUpperCase() : ''
  cve.value=/^CVE-\d{4}-\d{4,}$/.test(code) ? code : ''
  result.value=null
  error.value=''
},{immediate:true})
const api=axios.create({baseURL:'/api/v1/mde',timeout:200000})
api.interceptors.request.use(config=>{
  config.headers.Authorization='Bearer '+(localStorage.getItem('token')||'')
  return config
})
const field=v=>{
  if(v==null||v==='')return '—'
  if(Array.isArray(v))return v.length?v.join('、'):'—'
  if(typeof v==='object')return JSON.stringify(v)
  return String(v)
}
const plain=(title,key,width=150)=>({
  title,key,minWidth:width,ellipsis:{tooltip:true},render:r=>field(r[key])
})
const columns=[
  plain('设备名称','DeviceName',170),
  plain('设备 ID','DeviceId',190),
  plain('Region / 设备组','MachineGroup',145),
  plain('手动标签','DeviceManualTags',160),
  plain('动态标签','DeviceDynamicTags',160),
  plain('内网 IP','IPAddresses',140),
  plain('公网 IP','PublicIP',140),
  plain('登录名','LoginName',165),
  plain('真实姓名','AccountDisplayName',145),
  plain('部门','Department',160),
  {title:'设备状态',key:'SensorHealthState',width:115,render:r=>h(NTag,{type:r.SensorHealthState==='Active'?'success':'default',size:'small'},()=>field(r.SensorHealthState))},
  plain('最后上线（北京时间）','LastSeen',190),
  plain('操作系统','OSPlatform',145),
  plain('CVE','CveId',175),
  plain('受影响软件','SoftwareName',220),
  plain('软件版本','SoftwareVersion',190),
  {title:'漏洞等级',key:'VulnerabilitySeverityLevel',width:115,render:r=>{
    const value=field(r.VulnerabilitySeverityLevel)
    const type=/critical/i.test(value)?'error':/high/i.test(value)?'warning':'default'
    return h(NTag,{type,size:'small'},()=>value)
  }}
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
    if(cve.value.trim().toUpperCase()===text) result.value=response.data.data
  }catch(e){
    if(cve.value.trim().toUpperCase()===text) error.value=typeof e.response?.data?.detail==='string'?e.response.data.detail:e.message
  }finally{
    loading.value=false
  }
}
</script>
<style scoped>
.page{box-sizing:border-box;max-width:100%;padding:18px 16px 32px;min-width:0}
h2{margin:0}
</style>