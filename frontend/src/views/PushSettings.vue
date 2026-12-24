<template>
<div style="max-width:950px;margin:35px auto;padding:20px">
<n-space justify="space-between" align="center"><h2>推送配置</h2><n-button @click="$router.push('/sources')">返回来源配置</n-button></n-space>
<n-alert type="info" style="margin-bottom:16px">符合条件的漏洞情报直接推送；缺少 CVE 或等级未知且命中关键词的进入人工审核。静默时间内跳过推送，不会自动补发。</n-alert>
<n-card title="已保存的企业微信配置列表" style="margin-bottom:16px">
<n-data-table :columns="savedColumns" :data="savedRows" :row-key="row=>row.id"/>
</n-card>
<n-card id="wecom-editor" title="企业微信机器人" style="margin-bottom:16px">
<n-space align="center"><span>启用企业微信</span><n-switch v-model:value="form.wecom_enabled"/></n-space>
<n-form-item label="机器人 Webhook"><n-input v-model:value="form.wecom_webhook" placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..."/></n-form-item>
<n-text depth="3">{{hasWebhook?'已保存，可直接查看或修改 Webhook':'尚未保存 Webhook'}}</n-text>
<n-space style="margin-top:12px"><n-button type="primary" :loading="saving" @click="save">保存配置</n-button><n-button :loading="testing" @click="test">发送测试消息</n-button></n-space>
</n-card>
<n-card id="error-wecom-editor" title="异常告警机器人（独立推送）" style="margin-bottom:16px">
<n-alert type="info" style="margin-bottom:12px">采集失败、接口无法访问、爬虫报错、推送异常时发送错误详情，不发送普通情报。</n-alert>
<n-space align="center"><span>启用异常告警</span><n-switch v-model:value="form.error_wecom_enabled"/></n-space>
<n-form-item label="异常机器人 Webhook"><n-input v-model:value="form.error_wecom_webhook" placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..."/></n-form-item>
<n-text depth="3">{{hasErrorWebhook?'已保存，可直接查看或修改异常告警 Webhook':'尚未保存异常告警 Webhook'}}</n-text>
<n-form-item label="异常告警 Markdown 模板（可编辑）" style="margin-top:14px">
<n-input v-model:value="form.error_message_template" type="textarea" :rows="9" placeholder="输入异常告警模板"/>
</n-form-item>
<n-text depth="3">支持变量：{task} 任务名、{time} 告警时间、{details} 错误详情。直接换行即可，不需要输入 \\n。</n-text>
<n-space style="margin-top:10px"><n-button size="small" @click="resetErrorTemplate">恢复默认模板（保存后生效）</n-button></n-space>
<h3>异常告警预览</h3>
<pre style="white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:14px;border-radius:6px">{{errorPreview}}</pre>
<n-space style="margin-top:12px"><n-button type="primary" :loading="saving" @click="save">保存异常机器人配置</n-button><n-button :loading="testingError" @click="testError">发送异常测试消息</n-button></n-space>
</n-card>
<n-card title="AI 研判联动"><n-alert type="info">只使用 AI 配置中的全局开关，研判完成后与漏洞情报合并为一条消息推送。</n-alert><n-button @click="$router.push('/ai-settings')">AI 研判配置</n-button></n-card><n-card title="推送规则">
<n-form-item label="允许推送的等级（不勾选表示不限等级）"><n-checkbox-group v-model:value="form.severity_filter"><n-space><n-checkbox v-for="x in levels" :key="x" :value="x" :label="x"/></n-space></n-checkbox-group></n-form-item>
<n-form-item label="允许推送的来源（英文逗号分隔；留空表示全部来源）"><n-input v-model:value="form.source_filter" placeholder="奇安信,GitHub Advisory"/></n-form-item>
<n-form-item label="静默开始时间（HH:MM，服务器本地时间）"><n-input v-model:value="form.quiet_start" placeholder="例如 23:00"/></n-form-item>
<n-form-item label="静默结束时间（HH:MM）"><n-input v-model:value="form.quiet_end" placeholder="例如 08:00"/></n-form-item>
<n-button type="primary" :loading="saving" @click="save">保存全部规则</n-button>
</n-card><n-card title="企业微信推送模板" style="margin-top:16px"><n-alert type="info" style="margin-bottom:12px">支持变量：{title} 标题、{cve} 编号、{severity} 等级、{source} 来源、{disclosure} 披露时间（缺失显示 -，漏洞模板未配置时自动补充）、{description} 描述、{solutions} 修复建议、{url} 原始链接。直接按回车换行；旧模板中的 \\n 会自动转成真实换行。修改后保存即生效。</n-alert><n-input v-model:value="form.message_template" type="textarea" :rows="12" placeholder="输入 Markdown 推送模板"/><n-space style="margin-top:12px"><n-button type="primary" :loading="saving" @click="save">保存推送模板</n-button><n-button @click="resetTemplate">恢复默认模板（需保存）</n-button></n-space><h3>实时预览</h3><pre style="white-space:pre-wrap;background:#f5f7fa;padding:16px;border-radius:6px">{{preview}}</pre></n-card><n-card title="安全文章推送模板" style="margin-top:16px"><n-alert type="info" style="margin-bottom:12px">非 RSS 爬虫安全文章使用此独立模板。{disclosure} 显示采集时间；支持 {title}、{cve}、{severity}、{source}、{description}、{url} 等变量；文章等级不着色。</n-alert><n-input v-model:value="form.article_template" type="textarea" :rows="8" placeholder="输入安全文章 Markdown 模板"/><n-space style="margin-top:12px"><n-button type="primary" :loading="saving" @click="save">保存文章模板</n-button><n-button @click="resetArticleTemplate">恢复默认文章模板（需保存）</n-button></n-space><h3>文章预览</h3><pre style="white-space:pre-wrap;background:#f5f7fa;padding:16px;border-radius:6px">{{articlePreview}}</pre></n-card></div>
</template>
<script setup>
import {ref,computed,onMounted,h} from 'vue'
import axios from 'axios'
import {NCard,NSpace,NButton,NAlert,NFormItem,NInput,NSwitch,NText,NCheckbox,NCheckboxGroup,NDataTable,useMessage} from 'naive-ui'
const msg=useMessage(),saving=ref(false),testing=ref(false),hasWebhook=ref(false),hasErrorWebhook=ref(false),testingError=ref(false),levels=['严重','高危','中危','低危','未知']
const savedRows=computed(()=>{
  const rows=[]
  if(hasWebhook.value)rows.push({id:1,name:'企业微信情报机器人',status:form.value.wecom_enabled?'已启用':'已关闭',secret:form.value.wecom_webhook,target:'wecom-editor'})
  if(hasErrorWebhook.value)rows.push({id:2,name:'企业微信异常告警机器人',status:form.value.error_wecom_enabled?'已启用':'已关闭',secret:form.value.error_wecom_webhook,target:'error-wecom-editor'})
  return rows
})
const savedColumns=[{title:'配置名称',key:'name'},{title:'状态',key:'status'},{title:'Webhook',key:'secret',ellipsis:{tooltip:true}},{title:'操作',key:'actions',render:row=>h(NButton,{size:'small',onClick:()=>document.getElementById(row.target)?.scrollIntoView({behavior:'smooth'})},()=> '编辑')}]

const defaultTemplate="## WatchVuln 漏洞情报\n> **标题**：{title}\n> **CVE**：{cve}\n> **等级**：{severity}\n> **来源**：{source}\n> **披露时间**：{disclosure}\n> **原始数据**：[查看原文]({url})"
const defaultErrorTemplate="## 🚨 SCC CVE 采集异常告警\n> **任务**：{task}\n> **时间**：{time}\n> **异常详情**：\n{details}\n\n> 请检查「运行记录」及对应采集源。"
const defaultArticleTemplate="## WatchVuln 安全文章\n> **标题**：{title}\n> **CVE**：{cve}\n> **危害等级**：{severity}\n> **来源**：{source}\n> **采集时间**：{disclosure}\n> **原始数据**：[查看原文]({url})"
// Convert legacy literal \n (including double-escaped variants) into real line breaks.
function normalizeTemplateNewlines(value){
  return String(value??'').replace(/\\+n/g,'\n')
}
const templateFields=['message_template','article_template','error_message_template']
function disclosureLabel(text){
  return text.replaceAll('披露时间（北京时间）','披露时间').replaceAll('**披露日期**：{disclosure}','**披露时间**：{disclosure}')
}
function normalizeTemplates(data){
  const result={...data}
  for(const key of templateFields){
    if(typeof result[key]==='string')result[key]=normalizeTemplateNewlines(result[key])
  }
  if(result.message_template)result.message_template=disclosureLabel(result.message_template)
  return result
}
const form=ref({wecom_enabled:false,wecom_webhook:'',error_wecom_enabled:false,error_wecom_webhook:'',error_message_template:defaultErrorTemplate,severity_filter:[],source_filter:'',quiet_start:'',quiet_end:'',dedup_hours:0,message_template:defaultTemplate,article_template:defaultArticleTemplate})
function resetErrorTemplate(){form.value.error_message_template=defaultErrorTemplate}
const errorPreview=computed(()=>{
  const sample={
    task:'统一采集（RSS + Python）（部分失败）',
    time:'2026-11-13 15:59:11 +0800',
    details:['> • 奇安信cve采集：408，爬虫执行超过35秒','> • 来源：奇安信cve采集；HTTP：未知'].join('\n')
  }
  let result=normalizeTemplateNewlines(form.value.error_message_template)
  for(const [key,value] of Object.entries(sample)){
    result=result.split('{'+key+'}').join(value)
  }
  return result
})
function resetArticleTemplate(){form.value.article_template=defaultArticleTemplate}
const articlePreview=computed(()=>{const sample={title:"示例安全文章",cve:"CVE-2026-12345",severity:"高危",source:"安全研究团队",disclosure:"2026-10-28 08:38:00",description:"文章摘要",url:"https://example.com"};let result=normalizeTemplateNewlines(form.value.article_template);for(const [key,value] of Object.entries(sample))result=result.split("{"+key+"}").join(value);return result})
function resetTemplate(){form.value.message_template=defaultTemplate}
const preview=computed(()=>{const sample={title:'Apache 示例漏洞',cve:'CVE-2026-12345',severity:'高危',source:'奇安信',disclosure:'2026-10-26 09:30:00',description:'示例漏洞描述',solutions:'参考官方修复公告',url:'https://example.com'};let result=disclosureLabel(normalizeTemplateNewlines(form.value.message_template));if(!result.includes('{disclosure}'))result=result.trimEnd()+'\n> **披露时间**：{disclosure}';for(const [key,value] of Object.entries(sample))result=result.split('{'+key+'}').join(value);return result})
const aiSources=ref([]),loadingSources=ref(false)
const authHeaders=()=>({Authorization:'Bearer '+(localStorage.getItem('token')||'')})
const aiColumns=[{title:'情报来源',key:'name'},{title:'来源类型',key:'kind',render:r=>r.kind==='rss'?'RSS':'Python 爬虫'},{title:'AI 联动',key:'ai_enabled',render:r=>h(NSwitch,{value:!!r.ai_enabled,'onUpdate:value':v=>toggleAI(r,v)})}]
async function loadSources(){loadingSources.value=true;try{
const [rss,python]=await Promise.all([axios.get('/api/v1/settings/sources',{headers:authHeaders()}),axios.get('/api/v1/crawlers',{headers:authHeaders()})])
aiSources.value=[...rss.data.data.map(x=>({...x,kind:'rss'})),...python.data.data.map(x=>({...x,kind:'python'}))]
}catch(e){msg.error('加载 AI 来源列表失败：'+(e.response?.data?.detail||e.message))}finally{loadingSources.value=false}}
async function toggleAI(row,value){try{
const url=row.kind==='rss'?'/api/v1/settings/sources/'+row.id:'/api/v1/crawlers/'+row.id
const body=row.kind==='rss'?{name:row.name,adapter:row.adapter,notes:row.notes,enabled:row.enabled,ai_enabled:value}:{name:row.name,code:row.code,content_type:row.content_type,ai_enabled:value}
await axios.put(url,body,{headers:authHeaders()});row.ai_enabled=value;msg.success(value?'已启用 DeepSeek AI 联动':'已关闭 AI 联动')
}catch(e){msg.error(e.response?.data?.detail||e.message)}}
const http=axios.create({baseURL:'/api/v1/settings/push'})
http.interceptors.request.use(c=>{c.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return c})
async function load(){try{const d=(await http.get('')).data.data;hasWebhook.value=d.has_webhook;hasErrorWebhook.value=d.has_error_webhook;form.value=normalizeTemplates({...form.value,...d})}catch(e){msg.error(String(e.response?.data?.detail||e.message))}}
async function save(){saving.value=true;try{const payload=normalizeTemplates(form.value);await http.put('',payload);form.value=payload;msg.success('配置已保存');await load()}catch(e){msg.error(String(e.response?.data?.detail||e.message))}finally{saving.value=false}}
async function test(){testing.value=true;try{await http.post('/test');msg.success('测试消息已发送')}catch(e){msg.error(String(e.response?.data?.detail||e.message))}finally{testing.value=false}}
async function testError(){testingError.value=true;try{await http.post('/test-error');msg.success('异常测试消息已发送')}catch(e){msg.error(String(e.response?.data?.detail||e.message))}finally{testingError.value=false}}
onMounted(()=>{load();loadSources()})
</script>
