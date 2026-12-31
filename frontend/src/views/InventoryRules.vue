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
  <n-card title="资产查询 · 企业微信机器人" style="margin-top:16px">
    <n-space vertical :size="14">
      <n-text depth="3">仅用于资产查询。保存地址不会发送消息，群内所有成员都能看到主动推送的结果。</n-text>
      <n-input v-model:value="hook" type="password" show-password-on="click" autocomplete="off"
        :disabled="!!working" :placeholder="configured?'已配置 Webhook，输入新地址可替换':'粘贴企业微信群机器人 Webhook 地址'"/>
      <n-space align="center">
        <n-button type="primary" :loading="working==='save'" :disabled="!!working||!hook.trim()" @click="operate('save')">保存 Webhook</n-button>
        <n-button :disabled="!available" :loading="working==='test'" @click="operate('test')">发送测试消息</n-button>
        <n-popconfirm positive-text="删除" negative-text="取消" @positive-click="operate('delete')">
          <template #trigger><n-button type="error" secondary :disabled="!available">删除配置</n-button></template>
          删除资产查询机器人的地址？
        </n-popconfirm>
        <n-text>{{configured?'已配置':'未配置'}}</n-text>
      </n-space>
      <n-divider style="margin:4px 0"/>
      <n-text>查询本地统一资产列表，最多 100 条，仅发送非空字段。长消息自动分包。</n-text>
      <n-input v-model:value="term" clearable placeholder="输入 IP、设备名称、域名或负责人" :disabled="!!working"
        @keyup.enter="available&&term.trim()&&operate('preview')"/>
      <n-space align="center">
        <n-button :disabled="!available||!term.trim()" :loading="working==='preview'" @click="operate('preview')">查询并预览</n-button>
        <n-popconfirm positive-text="确认发送" negative-text="取消" @positive-click="operate('send')">
          <template #trigger>
            <n-button type="primary" :disabled="!available||!preview" :loading="working==='send'">发送到企业微信群</n-button>
          </template>
          即将向已配置的群发送 {{preview?.total}} 条资产信息，确认发送？
        </n-popconfirm>
      </n-space>
      <pre v-if="preview" class="preview">{{preview.text}}</pre>
    </n-space>
  </n-card>
</div>
</template>
<script setup>
import {ref,onMounted,computed,watch} from 'vue'
import axios from 'axios'
import {NDivider,NPopconfirm,NButton,NCard,NCheckbox,NInput,NSelect,NSpace,NText,useMessage} from 'naive-ui'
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
const bot='/inventory/wecom'
const configured=ref(false),hook=ref(''),term=ref(''),working=ref(''),preview=ref(null)
const available=computed(()=>configured.value&&!working.value&&!hook.value.trim())
watch([hook,term],()=>{preview.value=null})
async function operate(action){
  if(working.value)return
  working.value=action
  try{
    if(action==='load'){
      configured.value=(await http.get(bot)).data.configured
    }else if(action==='save'||action==='delete'){
      const res=action==='save'?await http.put(bot,{url:hook.value.trim()}):await http.delete(bot)
      configured.value=res.data.configured
      hook.value=''
      preview.value=null
      msg.success(configured.value?'Webhook 已保存':'已删除机器人配置')
    }else if(action==='preview'){
      preview.value=null
      preview.value=(await http.post(bot+'/preview',{search:term.value})).data
    }else if(action==='test'){
      await http.post(bot+'/test')
      msg.success('测试消息已发送')
    }else if(action==='send'&&preview.value){
      const id=preview.value.preview_id
      preview.value=null
      await http.post(bot+'/send',{search:term.value,preview_id:id},{timeout:600000})
      msg.success('资产信息已推送')
    }
  }catch(e){msg.error(err(e),{duration:6000})}
  finally{working.value=''}
}
onMounted(()=>operate('load'))
onMounted(loadAssetQuery)
</script>
<style scoped>
.preview{white-space:pre-wrap;overflow-wrap:anywhere;max-height:380px;overflow:auto;background:#f4f7fb;padding:16px;border-radius:8px;font:inherit;line-height:1.7}
.page{box-sizing:border-box;margin:18px auto;padding:0 16px 32px;max-width:1150px;min-width:0}
h2{margin:0 0 16px}
.asset-rule-row{display:grid;grid-template-columns:28px minmax(100px,1fr) minmax(140px,1fr) minmax(140px,2fr) auto auto;align-items:center;gap:8px;margin-top:10px}
.asset-rule-order{text-align:center;font-weight:600;color:#65758a}
@media(max-width:980px){.asset-rule-row{grid-template-columns:24px minmax(0,1fr)}.asset-rule-row>:nth-child(n+3){grid-column:2}}

</style>
