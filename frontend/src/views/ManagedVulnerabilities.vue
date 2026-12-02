<template>
  <div class="page">
    <n-space justify="space-between" align="center">
      <div><h2>漏洞列表</h2><n-text depth="3">日常安全审计漏洞台账，与 CVE 情报采集完全独立。</n-text></div>
      <n-space><n-button @click="downloadTemplate" :loading="downloading">模板导出</n-button><n-button @click="chooseImport" :loading="importing">批量导入</n-button><n-button @click="load">刷新</n-button><n-button type="primary" @click="startCreate">新增漏洞</n-button><input ref="importInput" type="file" accept=".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" hidden @change="onImportFile"/></n-space>
    </n-space>
    <n-space style="margin:18px 0" align="center" wrap>
      <n-input v-model:value="search" clearable placeholder="搜索编号、漏洞标题、备注" style="width:270px" @keyup.enter="applyFilters"/>
      <n-select v-model:value="severity" :options="severityOptions" clearable placeholder="等级" style="width:125px" @update:value="applyFilters"/>
      <n-select v-model:value="status" :options="statusOptions" clearable placeholder="是否修复" style="width:130px" @update:value="applyFilters"/>
      <n-select v-model:value="workflowState" :options="workflowOptions" clearable placeholder="漏洞状态" style="width:160px" @update:value="applyFilters"/>
      <n-button @click="applyFilters">查询</n-button>
      <n-text depth="3">共 {{total}} 条</n-text>
    </n-space>
    <n-data-table :columns="columns" :data="items" :loading="loading" :row-key="r=>r.id" :pagination="false" :scroll-x="1210" :single-line="false" striped/>
    <n-space justify="end" style="margin-top:16px"><n-pagination :page="page" :page-size="20" :item-count="total" @update:page="changePage"/></n-space>
    <n-modal v-model:show="importResultVisible" preset="card" title="批量导入结果" style="width:min(720px,95vw)"><n-alert :type="importResult.failed ? 'warning' : 'success'">成功：{{importResult.imported}} 条；失败：{{importResult.failed}} 条。{{importResult.failed ? '存在错误，本次未写入任何漏洞。' : '已完成导入。'}}</n-alert><n-data-table v-if="importResult.errors?.length" style="margin-top:16px" :columns="importErrorColumns" :data="importResult.errors" :pagination="{pageSize:10}"/></n-modal>
    <n-modal v-model:show="editVisible" preset="card" :title="editingId?'编辑漏洞':'新增漏洞'" style="width:min(870px,96vw);max-height:93vh;overflow-y:auto" @after-leave="revokeBlobs">
      <n-form label-placement="top">
        <n-form-item label="漏洞标题" required><n-input v-model:value="form.title" placeholder="请输入漏洞标题" maxlength="500" show-count/></n-form-item>
        <n-grid :cols="2" :x-gap="16">
          <n-form-item-gi label="漏洞等级"><n-select v-model:value="form.severity" :options="severityOptions"/></n-form-item-gi>
          <n-form-item-gi label="是否修复"><n-select v-model:value="form.status" :options="statusOptions"/></n-form-item-gi>
          <n-form-item-gi span="2" label="漏洞状态"><n-select v-model:value="form.workflow_state" :options="workflowOptions"/></n-form-item-gi>
        </n-grid>
        <n-form-item label="漏洞详情">
          <div class="details-wrap">
            <n-space align="center" style="margin-bottom:8px">
              <n-button size="small" :loading="uploading" @click="chooseImage">插入图片</n-button>
              <n-text depth="3">可直接粘贴截图（Ctrl+V / Command+V），支持文字与多张图片，单张≤8MB</n-text>
            </n-space>
            <input ref="fileInput" type="file" accept="image/png,image/jpeg,image/gif,image/webp" hidden @change="fileChanged"/>
            <div ref="editor" class="detail-editor" contenteditable="true" aria-label="漏洞详情编辑器" @paste="onPaste" @drop.prevent="onDrop" @dragover.prevent @input="syncDetails"></div>
          </div>
        </n-form-item>
        <n-form-item label="备注"><n-input v-model:value="form.remark" type="textarea" :autosize="{minRows:2,maxRows:8}" maxlength="10000" placeholder="修复进度、复测结果等"/></n-form-item>
      </n-form>
      <n-space justify="end"><n-button @click="editVisible=false">取消</n-button><n-button type="primary" :loading="saving||uploading" :disabled="!form.title.trim()||uploading" @click="save">保存</n-button></n-space>
    </n-modal>
  </div>
</template>
<script setup>
import {h,ref,nextTick,onMounted} from 'vue'
import axios from 'axios'
import {NAlert,NButton,NDataTable,NForm,NFormItem,NFormItemGi,NGrid,NInput,NModal,NPagination,NSelect,NSpace,NTag,NText,useMessage} from 'naive-ui'
const http=axios.create({baseURL:'/api/v1/vulnerability-management'})
http.interceptors.request.use(cfg=>{cfg.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return cfg})
const msg=useMessage()
const items=ref([]),total=ref(0),page=ref(1),loading=ref(false),saving=ref(false),uploading=ref(false)
const importInput=ref(null),importing=ref(false),downloading=ref(false),importResultVisible=ref(false),importResult=ref({imported:0,failed:0,errors:[]})
const importErrorColumns=[{title:"Excel行号",key:"row",width:110},{title:"错误原因",key:"reason"}]
const search=ref(''),severity=ref(null),status=ref(null),workflowState=ref(null)
const editVisible=ref(false),editingId=ref(null),editor=ref(null),fileInput=ref(null)
const blobPaths=new Map(),blobUrls=new Set()
const blank=()=>({title:'',severity:'高危',status:'未修复',workflow_state:'待分配',remark:'',details:''})
const form=ref(blank())
const severityOptions=['严重','高危','中危','低危','未知'].map(v=>({label:v,value:v}))
const statusOptions=['未修复','修复中','已修复','不适用'].map(v=>({label:v,value:v}))
const workflowOptions=['待分配','修复中','已修复','复测不通过'].map(v=>({label:v,value:v}))
const columns=[
 {title:'编号',key:'id',width:90,render:r=>'#'+r.id},
 {title:'漏洞标题',key:'title',minWidth:340},
 {title:'等级',key:'severity',width:90,render:r=>h(NTag,{size:'small',type:r.severity==='严重'?'error':r.severity==='高危'?'warning':'default'},()=>r.severity)},
 {title:'登记时间',key:'created_at',width:185,render:r=>r.created_at?new Date(r.created_at).toLocaleString('zh-CN'):'—'},
 {title:'是否修复',key:'status',width:110,render:r=>h(NTag,{type:r.status==='已修复'?'success':r.status==='修复中'?'info':'default'},()=>r.status)},
 {title:'漏洞状态',key:'workflow_state',width:140,render:r=>h(NTag,{type:r.workflow_state==='已修复'?'success':r.workflow_state==='复测不通过'?'error':r.workflow_state==='修复中'?'info':'default'},()=>r.workflow_state||'待分配')},
 {title:'备注',key:'remark',minWidth:230,render:r=>h('div',{style:'white-space:pre-wrap;overflow-wrap:anywhere;max-height:85px;overflow:auto'},r.remark||'—')},
 {title:'操作',key:'action',width:140,render:r=>h(NSpace,{size:12},()=>[
   h(NButton,{type:'primary',text:true,onClick:()=>openEdit(r)},()=> '查看 / 编辑'),
   h(NButton,{type:'error',text:true,onClick:()=>remove(r)},()=> '删除')
 ])}
]
async function downloadTemplate(){
 downloading.value=true
 try{
   const r=await http.get("/import-template",{responseType:"blob"})
   const url=URL.createObjectURL(r.data)
   const a=document.createElement("a");a.href=url;a.download="漏洞管理_批量导入模板.xlsx";document.body.appendChild(a);a.click();a.remove();URL.revokeObjectURL(url)
 }catch(e){msg.error(e.response?.data?.detail||"模板下载失败")}
 finally{downloading.value=false}
}
function chooseImport(){importInput.value?.click()}
async function onImportFile(e){
 const file=e.target.files?.[0];e.target.value="";if(!file)return
 if(!file.name.toLowerCase().endsWith(".xlsx")){msg.error("请选择.xlsx文件");return}
 if(file.size>5*1024*1024){msg.error("Excel文件不能超过5MB");return}
 if(!confirm("确认批量导入 "+file.name+" ？校验全部通过才会入库。"))return
 importing.value=true
 try{
   const data=new FormData();data.append("file",file)
   const r=await http.post("/import",data)
   importResult.value=r.data.data||{imported:0,failed:0,errors:[]};importResultVisible.value=true
   if(r.data.code===0){msg.success("成功导入 "+importResult.value.imported+" 条审计漏洞");page.value=1;await load()}
   else msg.warning(r.data.message||"导入校验失败")
 }catch(e){msg.error(e.response?.data?.detail||"导入失败")}
 finally{importing.value=false}
}
async function load(){
 loading.value=true
 try{const response=await http.get('/findings',{params:{page:page.value,size:20,q:search.value,severity:severity.value||'',status:status.value||'',workflow_state:workflowState.value||''}});items.value=response.data.data.list;total.value=response.data.data.total}
 catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{loading.value=false}
}
function applyFilters(){page.value=1;load()}
function changePage(p){page.value=p;load()}
function revokeBlobs(){for(const url of blobUrls)URL.revokeObjectURL(url);blobUrls.clear();blobPaths.clear()}
async function loadEditor(html){
 await nextTick()
 if(!editor.value)return
 const temp=document.createElement('div')
 temp.innerHTML=html||''
 // Server sanitizes stored HTML. Render private images through authenticated Blob URLs.
 for(const img of temp.querySelectorAll('img')){
   const src=img.getAttribute('src')||''
   if(!/^\/api\/v1\/vulnerability-management\/images\/[a-f0-9]{32}$/.test(src)){img.remove();continue}
   try{
     const resp=await http.get(src.replace('/api/v1/vulnerability-management',''),{responseType:'blob'})
     const url=URL.createObjectURL(resp.data)
     blobUrls.add(url);blobPaths.set(url,src);img.setAttribute('src',url)
   }catch(e){img.replaceWith(document.createTextNode('[图片加载失败]'))}
 }
 if(editor.value)editor.value.innerHTML=temp.innerHTML
}
async function startCreate(){revokeBlobs();editingId.value=null;form.value=blank();editVisible.value=true;await loadEditor('')}
async function openEdit(row){
 revokeBlobs();editingId.value=row.id
 form.value={title:row.title,severity:row.severity,status:row.status,workflow_state:row.workflow_state||'待分配',remark:row.remark||'',details:row.details||''}
 editVisible.value=true;await loadEditor(form.value.details)
}
function syncDetails(){form.value.details=editor.value?.innerHTML||''}
function serializedDetails(){
 const temp=document.createElement('div');temp.innerHTML=editor.value?.innerHTML||''
 for(const img of temp.querySelectorAll('img')){
   const url=img.getAttribute('src')||''
   const stored=blobPaths.get(url)
   if(stored)img.setAttribute('src',stored)
   else if(!/^\/api\/v1\/vulnerability-management\/images\/[a-f0-9]{32}$/.test(url))img.remove()
 }
 return temp.innerHTML
}
function chooseImage(){fileInput.value?.click()}
async function fileChanged(e){const file=e.target.files?.[0];if(file)await insertImage(file);e.target.value=''}
async function onDrop(e){const file=Array.from(e.dataTransfer?.files||[]).find(f=>f.type.startsWith('image/'));if(file)await insertImage(file)}
async function onPaste(e){
 const file=Array.from(e.clipboardData?.items||[]).find(item=>item.type.startsWith('image/'))?.getAsFile()
 if(file){e.preventDefault();await insertImage(file)}
}
async function insertImage(file){
 if(uploading.value)return
 if(file.size>8*1024*1024){msg.error('单张图片不得超过8MB');return}
 const allowed=['image/png','image/jpeg','image/gif','image/webp']
 if(!allowed.includes(file.type)){msg.error('仅支持PNG、JPG、GIF、WEBP图片');return}
 uploading.value=true
 try{
   const data=new FormData();data.append('file',file)
   const r=await http.post('/images',data)
   const url=URL.createObjectURL(file)
   blobUrls.add(url);blobPaths.set(url,r.data.data.url)
   const img=document.createElement('img');img.src=url;img.alt='审计截图'
   const p=document.createElement('p');p.appendChild(img)
   editor.value?.appendChild(p)
   editor.value?.appendChild(document.createElement('p'))
   syncDetails()
   msg.success('图片已插入，保存漏洞后正式关联')
 }catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{uploading.value=false}
}
async function save(){
 if(saving.value||uploading.value||!form.value.title.trim())return
 saving.value=true
 try{
   const data={...form.value,details:serializedDetails()}
   if(editingId.value)await http.put('/findings/'+editingId.value,data)
   else await http.post('/findings',data)
   msg.success('保存成功');editVisible.value=false;await load()
 }catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{saving.value=false}
}
async function remove(row){
 if(!confirm('确认删除审计漏洞 #'+row.id+'「'+row.title+'」？此操作不可恢复。'))return
 try{await http.delete('/findings/'+row.id);msg.success('已删除');if(items.value.length===1&&page.value>1)page.value--;await load()}
 catch(e){msg.error(e.response?.data?.detail||e.message)}
}
onMounted(load)
</script>
<style scoped>
.page{box-sizing:border-box;margin:20px auto;padding:24px;width:calc(100% - 36px);background:white;border-radius:10px;min-width:0}
h2{margin:0 0 6px}
.details-wrap{width:100%}
.detail-editor{min-height:190px;max-height:380px;overflow-y:auto;padding:12px 15px;border:1px solid #d9d9d9;border-radius:6px;outline:none;line-height:1.65;overflow-wrap:anywhere}
.detail-editor:focus{border-color:#2080f0}
.detail-editor :deep(img){display:block;max-width:100%;height:auto;margin:12px 0;border-radius:4px}
</style>
