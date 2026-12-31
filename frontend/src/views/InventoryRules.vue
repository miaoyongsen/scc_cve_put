<template>
<div class="page">
  <n-card>
      <n-space justify="space-between" align="center" style="margin-bottom:8px">
        <strong>资产类型正则匹配规则</strong>
        <n-button size="small" :disabled="!assetLoaded || assetSaving || assetRules.length>=100" @click="addAssetRule">新增规则</n-button>
      </n-space>
      <n-text depth="3">按所选字段进行正则匹配（不区分大小写），从上到下执行；多个规则命中时以最后一条为准。免提醒仅影响后续 IP 变更，历史记录仍保留。</n-text>
      <div v-for="(rule,index) in assetRules" :key="index" class="asset-rule-row">
        <span class="asset-rule-order">{{index+1}}</span>
        <n-input v-model:value="rule.name" placeholder="规则名称，例如 笔记本" :maxlength="100" :disabled="assetSaving"/>
        <n-select v-model:value="rule.field" :options="assetMatchFields" placeholder="选择匹配字段" :disabled="assetSaving"/>
        <n-input v-model:value="rule.pattern" placeholder="正则表达式，例如 ^n" :maxlength="512" :disabled="assetSaving"/>
        <n-checkbox v-model:checked="rule.skip_dr" :disabled="assetSaving">免 DR 提醒</n-checkbox>
        <n-space :wrap="false" :size="6">
          <n-button size="small" :disabled="index===0 || assetSaving" @click="moveAssetRule(index,-1)">上移</n-button>
          <n-button size="small" :disabled="index===assetRules.length-1 || assetSaving" @click="moveAssetRule(index,1)">下移</n-button>
          <n-button size="small" type="error" :disabled="assetSaving" @click="assetRules.splice(index,1)">删除</n-button>
        </n-space>
      </div>
      <n-text v-if="!assetRules.length" depth="3" style="display:block;margin:12px 0">暂无规则，资产类型默认为未分类。</n-text>
      <n-space align="center" style="margin-top:16px">
        <n-button type="primary" :loading="assetSaving" :disabled="assetLoading || !assetLoaded" @click="saveAssetQuery">保存资产梳理规则</n-button>
        <n-button @click="$router.push('/inventory/assets')">前往资产梳理</n-button>
        <n-text depth="3">保存规则时重新分类并写入本地缓存；只有更新缓存才执行 KQL。</n-text>
      </n-space>
  </n-card>
</div>
</template>
<script setup>
import {ref,onMounted} from 'vue'
import axios from 'axios'
import {NButton,NCard,NCheckbox,NInput,NSelect,NSpace,NText,useMessage} from 'naive-ui'
const msg=useMessage()
const http=axios.create({baseURL:'/api/v1/mde',timeout:200000})
http.interceptors.request.use(c=>{c.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return c})
const err=e=>typeof e.response?.data?.detail==='string'?e.response.data.detail:e.message
const assetMatchFields=[
  ['设备名称','DeviceName'],['设备ID','DeviceId'],['设备组','MachineGroup'],
  ['设备标签','DeviceManualTags'],['本地IP','IPAddresses'],['公网IP','PublicIP'],
  ['登录账号','LoginName'],['用户姓名','AccountDisplayName'],['所属部门','Department'],
  ['传感器健康状态','SensorHealthState'],['最近上报时间','LastSeen'],['操作系统','OSPlatform'],
  ['最频繁登录账号','MostLogin'],['最少登录账号','LeastLogin'],['最近登录账号','LatestLogin']
].map(([label,value])=>({label,value}))
const assetRules=ref([])
const assetQuery=ref(''),assetSaving=ref(false),assetLoading=ref(false),assetLoaded=ref(false)
async function loadAssetQuery(){
  assetLoading.value=true
  try{
    const d=(await http.get('/asset-config')).data.data
    assetQuery.value=d.query
    assetRules.value=(d.rules||[]).map(rule=>({...rule,field:rule.field||'DeviceName'}))
    assetLoaded.value=true
  }catch(e){msg.error(err(e))}
  finally{assetLoading.value=false}
}
function addAssetRule(){assetRules.value.push({name:'',field:'DeviceName',pattern:''})}
function moveAssetRule(index,step){
  const target=index+step
  if(target<0||target>=assetRules.value.length)return
  const [rule]=assetRules.value.splice(index,1)
  assetRules.value.splice(target,0,rule)
}
async function saveAssetQuery(){
  if(assetRules.value.some(rule=>!rule.name.trim()||!rule.pattern.trim())){
    msg.error('请填写每条规则的名称和正则表达式');return
  }
  assetSaving.value=true
  try{
    const d=(await http.put('/asset-config',{rules:assetRules.value})).data.data
    assetQuery.value=d.query
    assetRules.value=d.rules
    msg.success('资产梳理规则已保存，未执行 MDE 查询')
  }catch(e){msg.error(err(e))}
  finally{assetSaving.value=false}
}
onMounted(loadAssetQuery)
</script>
<style scoped>
.page{box-sizing:border-box;margin:18px auto;padding:0 16px 32px;max-width:1150px;min-width:0}
h2{margin:0 0 16px}
.asset-rule-row{display:grid;grid-template-columns:28px minmax(100px,1fr) minmax(140px,1fr) minmax(140px,2fr) auto auto;align-items:center;gap:8px;margin-top:10px}
.asset-rule-order{text-align:center;font-weight:600;color:#65758a}
@media(max-width:980px){.asset-rule-row{grid-template-columns:24px minmax(0,1fr)}.asset-rule-row>:nth-child(n+3){grid-column:2}}

</style>
