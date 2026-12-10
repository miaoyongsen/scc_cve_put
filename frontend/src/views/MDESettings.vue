<template>
<div class="page">
  <n-space justify="space-between" align="center"><h2>MDE 系统配置</h2><n-tag type="info">Microsoft Graph</n-tag></n-space>
  <n-alert type="info" style="margin-bottom:16px">使用 Microsoft Entra ID 应用注册进行认证，不使用个人账号密码。请为应用授权 Microsoft Graph 的 ThreatHunting.Read.All（应用程序权限）并完成管理员同意。</n-alert>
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
          <n-input :value="form.api_url" readonly/>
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
  <n-card title="使用说明" style="margin-top:16px">
    <n-space vertical>
      <n-text>1. 在 Microsoft Entra ID 注册应用，获取 Tenant ID、Client ID。</n-text>
      <n-text>2. 新增 Client Secret，并妥善保管密钥值。</n-text>
      <n-text>3. 配置 Microsoft Graph API → 应用程序权限 → ThreatHunting.Read.All，管理员同意后再测试。</n-text>
      <n-text>4. 测试连通性会执行 `DeviceInfo | take 1`，不会修改 MDE 数据。</n-text>
      <n-text depth="3">密钥只在后端保存，前端不会回显。服务器使用本地加密密钥文件保护数据库中的密文；请保护服务器文件权限和备份。</n-text>
    </n-space>
  </n-card>
</div>
</template>
<script setup>
import {ref,onMounted} from 'vue'
import axios from 'axios'
import {NAlert,NButton,NCard,NForm,NFormItemGi,NGrid,NInput,NSpace,NTag,NText,useMessage} from 'naive-ui'
const msg=useMessage()
const form=ref({tenant_id:'',client_id:'',client_secret:'',api_url:'https://graph.microsoft.com/v1.0/security/runHuntingQuery'})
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
onMounted(load)
</script>
<style scoped>
.page{box-sizing:border-box;margin:18px auto;padding:0 16px 32px;max-width:1150px;min-width:0}
h2{margin:0 0 16px}
</style>