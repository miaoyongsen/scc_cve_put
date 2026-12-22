<template>
<div class="page">
  <n-space justify="space-between" align="center"><h2>MDE 系统配置</h2><n-tag type="info">Microsoft Defender</n-tag></n-space>
  <n-alert type="info" style="margin-bottom:16px">支持 Microsoft Graph 与旧版 Microsoft Defender for Endpoint API。两者的应用权限和 Token 资源不同，请按实际接口配置并完成管理员同意。</n-alert>
  <n-card title="连接设置">
    <n-form label-placement="top">
      <n-grid :cols="2" :x-gap="16" responsive="screen" item-responsive>
        <n-form-item-gi span="2 m:1" label="租户 ID（Tenant ID）">
          <n-input v-model:value="form.tenant_id" placeholder="Microsoft Entra Directory (tenant) ID"/>
        </n-form-item-gi>
        <n-form-item-gi span="2 m:1" label="应用 ID（Client ID）">
          <n-input v-model:value="form.client_id" placeholder="Application (client) ID"/>
        </n-form-item-gi>
        <n-form-item-gi span="2 m:1" label="客户端密钥（Client Secret）">
          <n-input v-model:value="form.client_secret" type="password" show-password-on="click" :placeholder="hasSecret?'已保存，留空保持不变':'请输入 Client Secret 值（不是密钥 ID）'"/>
        </n-form-item-gi>
        <n-form-item-gi span="2 m:1" label="MDE 查询接口地址">
          <n-select v-model:value="form.api_url" :options="apiOptions"/>
          <n-input v-model:value="form.api_url" style="margin-top:8px" placeholder="填写微软官方 MDE API 地址（仅支持列出的安全接口）"/>
          <n-text depth="3">Token Scope：{{tokenScope}}</n-text>
        </n-form-item-gi>
      </n-grid>
      <n-space>
        <n-button type="primary" :loading="saving" @click="save">保存配置</n-button>
        <n-button :loading="testing" @click="test">测试连通性</n-button>
        <n-button @click="$router.push('/mde-hunting')">前往高级查询</n-button>
      </n-space>
      <n-alert v-if="feedback" :type="feedback.ok?'success':'error'" style="margin-top:14px">{{feedback.message}}</n-alert>
    </n-form>
  </n-card>
  <n-card title="资产梳理规则" style="margin-top:16px">
    <n-form label-placement="top">
      <n-form-item label="全量资产查询语句">
        <n-input v-model:value="assetQuery" type="textarea" :autosize="{minRows:8,maxRows:25}" placeholder="请输入资产梳理 KQL，输出约定的 15 个字段" :disabled="assetLoading || assetSaving"/>
      </n-form-item>
      <n-space justify="space-between" align="center" style="margin-bottom:8px">
        <strong>资产类型正则匹配规则</strong>
        <n-button size="small" :disabled="!assetLoaded || assetSaving || assetRules.length>=100" @click="addAssetRule">新增规则</n-button>
      </n-space>
      <n-text depth="3">按所选字段进行正则匹配（不区分大小写），从上到下执行；多个规则命中时以最后一条为准。</n-text>
      <div v-for="(rule,index) in assetRules" :key="index" class="asset-rule-row">
        <span class="asset-rule-order">{{index+1}}</span>
        <n-input v-model:value="rule.name" placeholder="规则名称，例如 笔记本" :maxlength="100" :disabled="assetSaving"/>
        <n-select v-model:value="rule.field" :options="assetMatchFields" placeholder="选择匹配字段" :disabled="assetSaving"/>
        <n-input v-model:value="rule.pattern" placeholder="正则表达式，例如 ^n" :maxlength="512" :disabled="assetSaving"/>
        <n-space :wrap="false" :size="6">
          <n-button size="small" :disabled="index===0 || assetSaving" @click="moveAssetRule(index,-1)">上移</n-button>
          <n-button size="small" :disabled="index===assetRules.length-1 || assetSaving" @click="moveAssetRule(index,1)">下移</n-button>
          <n-button size="small" type="error" :disabled="assetSaving" @click="assetRules.splice(index,1)">删除</n-button>
        </n-space>
      </div>
      <n-text v-if="!assetRules.length" depth="3" style="display:block;margin:12px 0">暂无规则，资产类型默认为未分类。</n-text>
      <n-space align="center" style="margin-top:16px">
        <n-button type="primary" :loading="assetSaving" :disabled="assetLoading || !assetLoaded" @click="saveAssetQuery">保存资产梳理规则</n-button>
        <n-button @click="$router.push('/mde-assets')">前往资产梳理</n-button>
        <n-text depth="3">保存规则时重新分类并写入本地缓存；只有更新缓存才执行 KQL。</n-text>
      </n-space>
    </n-form>
  </n-card>
  <n-card title="使用说明" style="margin-top:16px">
    <n-space vertical>
      <n-text>1. 在 Microsoft Entra ID 注册应用，获取 Tenant ID、Client ID。</n-text>
      <n-text>2. 新增 Client Secret，并妥善保管密钥值。</n-text>
      <n-text>3. 如果选旧版 MDE 接口，应用需要 AdvancedQuery.Read.All；如果选 Graph，则需要 ThreatHunting.Read.All。完成管理员同意后再测试。</n-text>
      <n-text>4. 保存后再测试连通性，测试会执行 `DeviceInfo | take 1`，不会修改 MDE 数据。</n-text>
      <n-text depth="3">密钥只在后端保存，前端不会回显。服务器使用本地加密密钥文件保护数据库中的密文；请保护服务器文件权限和备份。</n-text>
    </n-space>
  </n-card>
</div>
</template>
<script setup>
import {ref,computed,onMounted} from 'vue'
import axios from 'axios'
import {NAlert,NButton,NCard,NForm,NFormItem,NFormItemGi,NGrid,NInput,NSelect,NSpace,NTag,NText,useMessage} from 'naive-ui'
const msg=useMessage()
const form=ref({tenant_id:'',client_id:'',client_secret:'',api_url:'https://graph.microsoft.com/v1.0/security/runHuntingQuery'})
const apiOptions=[
  {label:'旧版 MDE（当前公司接口）',value:'https://api.security.microsoft.com/api/advancedqueries/run'},
  {label:'旧版 MDE（securitycenter 域名）',value:'https://api.securitycenter.microsoft.com/api/advancedqueries/run'},
  {label:'Microsoft Graph（新接口）',value:'https://graph.microsoft.com/v1.0/security/runHuntingQuery'}
]
const tokenScope=computed(()=>form.value.api_url.includes('graph.microsoft.com')?'https://graph.microsoft.com/.default':'https://api.securitycenter.microsoft.com/.default')
const hasSecret=ref(false),saving=ref(false),testing=ref(false),feedback=ref(null)
const http=axios.create({baseURL:'/api/v1/mde',timeout:200000})
http.interceptors.request.use(c=>{c.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return c})
const err=e=>typeof e.response?.data?.detail==='string'?e.response.data.detail:e.message
async function load(){
  try{
    const d=(await http.get('/config')).data.data
    form.value={tenant_id:d.tenant_id||'',client_id:d.client_id||'',client_secret:'',api_url:d.api_url}
    hasSecret.value=!!d.has_secret
  }catch(e){msg.error(err(e))}
}
async function save(){
  saving.value=true;feedback.value=null
  try{
    const d=(await http.put('/config',form.value)).data.data
    form.value.client_secret=''
    hasSecret.value=d.has_secret
    feedback.value={ok:true,message:'MDE 配置已保存'}
    msg.success('保存成功')
  }catch(e){feedback.value={ok:false,message:err(e)}}
  finally{saving.value=false}
}
async function test(){
  testing.value=true;feedback.value=null
  try{
    const d=(await http.post('/test')).data.data
    feedback.value={ok:true,message:d.message+'；测试返回 '+d.rows+' 行'}
  }catch(e){feedback.value={ok:false,message:err(e)}}
  finally{testing.value=false}
}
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
    const d=(await http.put('/asset-config',{query:assetQuery.value,rules:assetRules.value})).data.data
    assetQuery.value=d.query
    assetRules.value=d.rules
    msg.success('资产梳理规则已保存，未执行 MDE 查询')
  }catch(e){msg.error(err(e))}
  finally{assetSaving.value=false}
}
onMounted(()=>{load();loadAssetQuery()})
</script>
<style scoped>
.page{box-sizing:border-box;margin:18px auto;padding:0 16px 32px;max-width:1150px;min-width:0}
h2{margin:0 0 16px}
.asset-rule-row{display:grid;grid-template-columns:28px minmax(100px,1fr) minmax(140px,1fr) minmax(140px,2fr) auto;align-items:center;gap:8px;margin-top:10px}
.asset-rule-order{text-align:center;font-weight:600;color:#65758a}
@media(max-width:760px){.asset-rule-row{grid-template-columns:24px minmax(0,1fr)}.asset-rule-row>:nth-child(n+3){grid-column:2}}

</style>
