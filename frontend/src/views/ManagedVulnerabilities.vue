<template>
  <div class="audit-shell">
    <div class="vuln-tab"><span>Vulnerability</span></div>
    <section class="search-panel">
      <label>Project:</label>
      <n-select v-model:value="project" :options="projectOptions" clearable placeholder="All Project" style="width:190px" @update:value="onProjectChanged"/>
      <label>Entity:</label>
      <n-select v-model:value="entity" :options="entityOptions" clearable placeholder="All Entity" style="width:185px"/>
      <label>Severity:</label>
      <n-select v-model:value="severity" :options="severityOptions" clearable placeholder="All Severity" style="width:180px"/>
      <label>Status:</label>
      <n-select v-model:value="sourceStatus" :options="eyStatusOptions" clearable placeholder="All Status" style="width:190px"/>
      <n-button class="search-button" @click="applyFilters">Search</n-button>
    </section>
    <section class="statistics-panel">
      <h2><span class="stats-icon">▤</span> Vulnerability Statistics</h2>
      <div class="stats-tiles">
        <button v-for="stat in severityStats" :key="stat.key" class="severity-tile" @click="severity=stat.key;applyFilters()">
          <strong :class="stat.color">{{stat.value}}</strong><span>{{stat.label}}</span>
        </button>
      </div>
    </section>
    <section class="details-panel">
      <div class="details-header">
        <h2>Vulnerability List</h2>
        <div class="header-actions">
          <n-input v-model:value="search" clearable placeholder="Search Finding / Project / Asset" style="width:290px" @keyup.enter="applyFilters"/>
          <n-button class="export-button" :loading="exporting" @click="exportRows">Export</n-button>
        </div>
      </div>
      <div class="ey-extra-actions">
        <span class="ey-extra-caption">SCC 管理操作</span>
        <n-button size="small" :loading="downloading" @click="downloadTemplate">模板导出</n-button>
        <n-button size="small" :loading="importing" @click="chooseImport">批量导入</n-button>
        <n-button size="small" type="primary" @click="startCreate">新增漏洞</n-button>
        <input ref="importInput" type="file" accept=".xls,.xlsx,.xlsm,.csv,.tsv,.ods" hidden @change="onImportFile"/>
      </div>
      <n-data-table class="vuln-table" :columns="columns" :data="items" :loading="loading" :row-key="r=>r.id" :pagination="false" :remote="true" @update:sorter="onTableSorter" :scroll-x="2390" :single-line="false"/>
      <div class="pager"><span>共 {{total}} 条</span><n-pagination :page="page" :page-size="20" :item-count="total" @update:page="changePage"/></div>
    </section>
    <n-modal v-model:show="importResultVisible" preset="card" title="批量导入结果" style="width:min(720px,95vw)"><n-alert :type="importResult.failed ? 'warning' : 'success'">成功：{{importResult.imported}} 条；失败：{{importResult.failed}} 条。{{importResult.failed ? '存在错误，本次未写入任何漏洞。' : '已完成导入。'}}</n-alert><n-data-table v-if="importResult.errors?.length" style="margin-top:16px" :columns="importErrorColumns" :data="importResult.errors" :pagination="{pageSize:10}"/></n-modal>
    <n-modal v-model:show="viewVisible" :mask-closable="true" @after-leave="closeDetailImages">
      <div class="finding-dialog" role="dialog" aria-label="Finding Details">
        <div class="finding-dialog-head"><span>Finding Details</span><button class="detail-close" type="button" aria-label="关闭详情" @click="viewVisible=false">×</button></div>
        <div v-if="viewRecord" class="finding-dialog-body">
          <section class="finding-section">
            <h3>Finding Overview</h3>
            <div class="detail-grid">
              <div class="detail-field wide"><span>Finding Name</span><p>{{viewRecord.title||'—'}}</p></div>
              <div class="detail-field"><span>Project</span><p>{{viewRecord.project||'—'}}</p></div>
              <div class="detail-field"><span>Entity</span><p>{{viewRecord.entity||'—'}}</p></div>
            </div>
          </section>
          <section class="finding-section">
            <h3>Asset Context</h3>
            <div class="detail-grid">
              <div class="detail-field"><span>Asset Name</span><p>{{viewRecord.asset_context?.asset_name||viewRecord.asset_name||'—'}}</p></div>
              <div class="detail-field"><span>Asset Number</span><p>{{viewRecord.asset_context?.da_no||viewRecord.da_no||'—'}}</p></div>
              <div class="detail-field"><span>Testing Type</span><p>{{viewRecord.asset_context?.testing_type||viewRecord.testing_type||'—'}}</p></div>
              <div class="detail-field"><span>Network</span><p>{{viewRecord.asset_context?.network||viewRecord.network||'—'}}</p></div>
              <div class="detail-field"><span>IT Owner</span><p>{{viewRecord.asset_context?.it_owner||'—'}}</p></div>
              <div class="detail-field"><span>Business Owner</span><p>{{viewRecord.asset_context?.business_owner||'—'}}</p></div>
            </div>
          </section>
          <section class="finding-section">
            <h3>Risk and Status</h3>
            <div class="detail-grid">
              <div class="detail-field"><span>Latest Severity</span><p>{{severityDisplay[viewRecord.severity]||viewRecord.severity||'—'}}</p></div>
              <div class="detail-field"><span>Status (EY)</span><p>{{viewRecord.source_status||'—'}}</p></div>
              <div class="detail-field"><span>Aging Day</span><p>{{viewRecord.aging_days??'—'}}</p></div>
              <div class="detail-field"><span>是否修复</span><p>{{viewRecord.status||'—'}}</p></div>
              <div class="detail-field"><span>SCC 内部处置状态</span><p>{{viewRecord.workflow_state||'待分配'}}</p></div>
            </div>
          </section>
          <section class="finding-section">
            <h3>Dates</h3>
            <div class="detail-grid">
              <div class="detail-field"><span>Open Date</span><p>{{formatDetailDate(viewRecord.open_date)}}</p></div>
              <div class="detail-field"><span>Closed Date</span><p>{{formatDetailDate(viewRecord.closed_date)}}</p></div>
            </div>
          </section>
          <section v-if="viewRecord.cvss_score||viewRecord.cvss_vector||viewRecord.cwe_title" class="finding-section">
            <h3>Technical Risk / 技术风险</h3>
            <div class="detail-grid">
              <div class="detail-field"><span>CVSS Version</span><p>{{viewRecord.cvss_version||'—'}}</p></div>
              <div class="detail-field"><span>CVSS Score</span><p>{{viewRecord.cvss_score||'—'}}</p></div>
              <div class="detail-field"><span>CVSS Vector</span><p>{{viewRecord.cvss_vector||'—'}}</p></div>
              <div class="detail-field"><span>CWE Title</span><p>{{viewRecord.cwe_title||'—'}}</p></div>
            </div>
          </section>
          <section v-if="viewRecord.description" class="finding-section">
            <h3>Description / 漏洞描述</h3><div class="detail-note">{{viewRecord.description}}</div>
          </section>
          <section v-if="viewRecord.recommendation" class="finding-section">
            <h3>Recommendation / 修复建议</h3><div class="detail-note">{{viewRecord.recommendation}}</div>
          </section>
          <section v-if="viewRecord.details" class="finding-section">
            <h3>漏洞详情</h3><div class="detail-rich" v-html="viewDetailsHtml"></div>
          </section>
          <section v-if="viewRecord.remark" class="finding-section">
            <h3>备注</h3><div class="detail-note">{{viewRecord.remark}}</div>
          </section>
        </div>
        <div class="finding-dialog-footer"><n-button @click="viewVisible=false">Cancel</n-button><n-button type="primary" :disabled="!viewRecord" @click="editFromDetails">编辑漏洞</n-button></div>
      </div>
    </n-modal>
    <n-modal v-model:show="editVisible" preset="card" :title="editingId?'编辑漏洞':'新增漏洞'" style="width:min(870px,96vw);max-height:93vh;overflow-y:auto" @after-leave="revokeBlobs">
      <n-form label-placement="top">
        <n-form-item label="漏洞标题" required><n-input v-model:value="form.title" placeholder="请输入漏洞标题" maxlength="500" show-count/></n-form-item>
        <n-grid :cols="2" :x-gap="16">
          <n-form-item-gi label="Project 项目"><n-input v-model:value="form.project" placeholder="所属项目"/></n-form-item-gi>
          <n-form-item-gi label="Entity 实体"><n-input v-model:value="form.entity" placeholder="实体"/></n-form-item-gi>
          <n-form-item-gi label="Asset Name 资产名称"><n-input v-model:value="form.asset_name" placeholder="资产名称"/></n-form-item-gi>
          <n-form-item-gi label="DA No 资产编号"><n-input v-model:value="form.da_no" placeholder="资产编号"/></n-form-item-gi>
          <n-form-item-gi label="Testing Type 测试类型"><n-input v-model:value="form.testing_type" placeholder="Pentest_Go-live"/></n-form-item-gi>
          <n-form-item-gi label="Network 网络"><n-input v-model:value="form.network" placeholder="Internal / Internet-facing"/></n-form-item-gi>
          <n-form-item-gi label="Latest Severity 等级"><n-select v-model:value="form.severity" :options="severityOptions"/></n-form-item-gi>
          <n-form-item-gi label="漏洞状态"><n-select v-model:value="form.workflow_state" :options="workflowOptions"/></n-form-item-gi>
          <n-form-item-gi span="2" label="是否修复"><n-select v-model:value="form.status" :options="statusOptions"/></n-form-item-gi>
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
        <n-grid :cols="2" :x-gap="16">
          <n-form-item-gi label="IT Owner"><n-input v-model:value="form.it_owner"/></n-form-item-gi>
          <n-form-item-gi label="Business Owner"><n-input v-model:value="form.business_owner"/></n-form-item-gi>
          <n-form-item-gi label="Open Date"><n-input v-model:value="form.open_date" placeholder="YYYY-MM-DD"/></n-form-item-gi>
          <n-form-item-gi label="Closed Date"><n-input v-model:value="form.closed_date" placeholder="YYYY-MM-DD"/></n-form-item-gi>
          <n-form-item-gi label="EY Status (原平台状态)"><n-input v-model:value="form.source_status" placeholder="Open / Closed / Accepted"/></n-form-item-gi>
          <n-form-item-gi label="CWE Title"><n-input v-model:value="form.cwe_title"/></n-form-item-gi>
        </n-grid>
        <n-form-item label="Description / 漏洞描述"><n-input v-model:value="form.description" type="textarea" :autosize="{minRows:2,maxRows:8}"/></n-form-item>
        <n-form-item label="Recommendation / 修复建议"><n-input v-model:value="form.recommendation" type="textarea" :autosize="{minRows:2,maxRows:8}"/></n-form-item>
        <n-form-item label="备注"><n-input v-model:value="form.remark" type="textarea" :autosize="{minRows:2,maxRows:8}" maxlength="10000" placeholder="修复进度、复测结果等"/></n-form-item>
      </n-form>
      <n-space justify="end"><n-button @click="editVisible=false">取消</n-button><n-button type="primary" :loading="saving||uploading" :disabled="!form.title.trim()||uploading" @click="save">保存</n-button></n-space>
    </n-modal>
  </div>
</template>
<script setup>
import {h,ref,computed,nextTick,onMounted} from 'vue'
import axios from 'axios'
import {NAlert,NButton,NDataTable,NForm,NFormItem,NFormItemGi,NGrid,NInput,NModal,NPagination,NSelect,NSpace,NTag,NText,useMessage} from 'naive-ui'
const http=axios.create({baseURL:'/api/v1/vulnerability-management'})
http.interceptors.request.use(cfg=>{cfg.headers.Authorization='Bearer '+(localStorage.getItem('token')||'');return cfg})
const msg=useMessage()
const items=ref([]),total=ref(0),page=ref(1),loading=ref(false),saving=ref(false),uploading=ref(false),exporting=ref(false)
const sortBy=ref("open_date"),sortOrder=ref("desc")
const overview=ref({total:0,severities:{}})
const project=ref(null),entity=ref(null),projectOptions=ref([]),entityOptions=ref([])
const severityStats=computed(()=>[
 {key:"高危",label:"High",value:Number(overview.value.severities?.["高危"]||0),color:"high"},
 {key:"中危",label:"Medium",value:Number(overview.value.severities?.["中危"]||0),color:"medium"},
 {key:"低危",label:"Low",value:Number(overview.value.severities?.["低危"]||0),color:"low"},
 {key:"严重",label:"Critical",value:Number(overview.value.severities?.["严重"]||0),color:"critical"},
 {key:"未知",label:"Unknown",value:Number(overview.value.severities?.["未知"]||0),color:"unknown"}
].filter(stat=>stat.key!=="严重"&&stat.key!=="未知"||stat.value>0))
const stats=[{key:"total",label:"全部漏洞",filter:null},{key:"待分配",label:"待分配",filter:"待分配"},{key:"修复中",label:"修复中",filter:"修复中"},{key:"已修复",label:"已修复",filter:"已修复"},{key:"复测不通过",label:"复测不通过",filter:"复测不通过"}]
const importInput=ref(null),importing=ref(false),downloading=ref(false),importResultVisible=ref(false),importResult=ref({imported:0,failed:0,errors:[]})
const importErrorColumns=[{title:"Excel行号",key:"row",width:110},{title:"错误原因",key:"reason"}]
const search=ref(''),severity=ref(null),status=ref(null),workflowState=ref(null),sourceStatus=ref(null)
const editVisible=ref(false),editingId=ref(null),editor=ref(null),fileInput=ref(null)
const viewVisible=ref(false),viewRecord=ref(null),viewDetailsHtml=ref("")
const detailBlobUrls=new Set()
const blobPaths=new Map(),blobUrls=new Set()
const blank=()=>({title:'',severity:'高危',status:'未修复',workflow_state:'待分配',project:'',entity:'',asset_name:'',da_no:'',testing_type:'',network:'',source_status:'',it_owner:'',business_owner:'',open_date:'',closed_date:'',aging_day:'',original_severity:'',cvss_version:'',cvss_score:'',cvss_vector:'',closed_on_retest_number:'',cwe_title:'',description:'',recommendation:'',remark:'',details:''})
const form=ref(blank())
const severityOptions=['严重','高危','中危','低危','未知'].map(v=>({label:v,value:v}))
const statusOptions=['未修复','修复中','已修复','不适用'].map(v=>({label:v,value:v}))
const workflowOptions=['待分配','修复中','已修复','复测不通过','风险接受'].map(v=>({label:v,value:v}))
const eyStatusOptions=['Open','Closed','Accepted'].map(v=>({label:v,value:v}))
const severityDisplay={'严重':'Critical','高危':'High','中危':'Medium','低危':'Low','未知':'Unknown'}
const columns=[
 {title:'Project',key:'project',sorter:'default',width:150,render:r=>r.project||'—'},
 {title:'Entity',key:'entity',sorter:'default',width:100,render:r=>r.entity||'—'},
 {title:'Finding Name',key:'title',sorter:'default',minWidth:265,render:r=>h('span',{class:'finding-name'},r.title)},
 {title:'Asset Name',key:'asset_name',sorter:'default',minWidth:225,render:r=>r.asset_name||'—'},
 {title:'DA No',key:'da_no',sorter:'default',width:125,render:r=>r.da_no||'—'},
 {title:'Testing Type',key:'testing_type',sorter:'default',width:145,render:r=>r.testing_type||'—'},
 {title:'Network',key:'network',sorter:'default',width:145,render:r=>r.network||'—'},
 {title:'Latest Severity',key:'severity',sorter:'default',width:130,render:r=>severityDisplay[r.severity]||r.severity||'—'},
 {title:'Open Date',key:'open_date',sorter:'default',defaultSortOrder:'descend',width:138,render:r=>formatDetailDate(r.open_date||r.created_at)},
 {title:'Closed Date',key:'closed_date',sorter:'default',width:138,render:r=>formatDetailDate(r.closed_date)},
 {title:'Aging Day',key:'aging_day',sorter:'default',width:112,render:r=>r.aging_day||'—'},
 {title:'Status',key:'source_status',sorter:'default',width:108,render:r=>r.source_status||'—'},
 {title:'IT Owner',key:'it_owner',sorter:'default',minWidth:145,render:r=>r.it_owner||'—'},
 {title:'Business Owner',key:'business_owner',sorter:'default',minWidth:160,render:r=>r.business_owner||'—'},
 {title:'Actions',key:'actions',width:145,fixed:'right',render:r=>h(NSpace,{size:8,wrap:false},()=>[
    h(NButton,{type:'primary',text:true,onClick:()=>openDetails(r)},()=> '▤ View Details'),
    h(NButton,{type:'error',text:true,onClick:()=>remove(r)},()=> '删除')
 ])}
]
async function loadOverview(){
 try{overview.value=(await http.get("/overview",{params:{project:project.value||"",entity:entity.value||"",source_status:sourceStatus.value||""}})).data.data}catch(e){msg.error("概览统计加载失败")}
}
async function loadFilters(){
 try{const r=await http.get("/filter-options",{params:{project:project.value||""}});projectOptions.value=r.data.data.projects.map(v=>({label:v,value:v}));entityOptions.value=r.data.data.entities.map(v=>({label:v,value:v}))}catch(e){msg.error("筛选项加载失败")}
}
function onProjectChanged(){entity.value=null;loadFilters()}
function refreshAll(){loadFilters();loadOverview();load()}
function selectStat(next){workflowState.value=next;applyFilters()}
function clearFilters(){search.value="";severity.value=null;status.value=null;workflowState.value=null;sourceStatus.value=null;project.value=null;entity.value=null;applyFilters()}
async function exportRows(){
 exporting.value=true
 try{
  const r=await http.get("/export",{params:{q:search.value,severity:severity.value||"",status:status.value||"",source_status:sourceStatus.value||"",project:project.value||"",entity:entity.value||""},responseType:"blob"})
  const url=URL.createObjectURL(r.data)
  const a=document.createElement("a");a.href=url;a.download="审计漏洞台账.xlsx";document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)
 }catch(e){msg.error("导出失败："+(e.message||"请重试"))}
 finally{exporting.value=false}
}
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
 if(!/\.(xls|xlsx|xlsm|csv|tsv|ods)$/i.test(file.name)){msg.error("支持xls、xlsx、xlsm、csv、tsv、ods");return}
 if(file.size>20*1024*1024){msg.error("文件不能超过20MB");return}
 if(!confirm("确认批量导入 "+file.name+" ？校验全部通过才会入库。"))return
 importing.value=true
 try{
   const data=new FormData();data.append("file",file)
   const r=await http.post("/import",data)
   importResult.value=r.data.data||{imported:0,failed:0,errors:[]};importResultVisible.value=true
   if(r.data.code===0){msg.success("成功导入 "+importResult.value.imported+" 条审计漏洞");page.value=1;await load();await loadOverview()}
   else msg.warning(r.data.message||"导入校验失败")
 }catch(e){msg.error(e.response?.data?.detail||"导入失败")}
 finally{importing.value=false}
}
async function load(){
 loading.value=true
 try{const response=await http.get('/findings',{params:{page:page.value,size:20,q:search.value,severity:severity.value||'',status:status.value||'',source_status:sourceStatus.value||'',project:project.value||'',entity:entity.value||'',sort_by:sortBy.value,sort_order:sortOrder.value}});items.value=response.data.data.list;total.value=response.data.data.total}
 catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{loading.value=false}
}
function applyFilters(){page.value=1;load();loadOverview()}
function changePage(p){page.value=p;load()}
function onTableSorter(sorter){
 const value=Array.isArray(sorter)?sorter.find(x=>x.order):sorter
 sortBy.value=value?.order?value.columnKey:'open_date'
 sortOrder.value=value?.order==='ascend'?'asc':'desc'
 page.value=1
 load()
}
function formatDetailDate(value){
 if(!value)return '—'
 const d=new Date(value)
 return Number.isNaN(d.getTime())?'—':d.toLocaleDateString('en-US',{year:'numeric',month:'short',day:'numeric'})
}
function closeDetailImages(){
 for(const url of detailBlobUrls)URL.revokeObjectURL(url)
 detailBlobUrls.clear()
 viewDetailsHtml.value=''
}
async function buildDetailHTML(source){
 const holder=document.createElement('div')
 holder.innerHTML=source||''
 for(const img of holder.querySelectorAll('img')){
   const src=img.getAttribute('src')||''
   if(!/^\/api\/v1\/vulnerability-management\/images\/[a-f0-9]{32}$/.test(src)){img.remove();continue}
   try{
     const response=await http.get(src.replace('/api/v1/vulnerability-management',''),{responseType:'blob'})
     const blobUrl=URL.createObjectURL(response.data)
     detailBlobUrls.add(blobUrl)
     img.setAttribute('src',blobUrl)
   }catch(e){img.replaceWith(document.createTextNode('[图片加载失败]'))}
 }
 return holder.innerHTML
}
async function openDetails(row){
 closeDetailImages()
 viewRecord.value=null
 try{
   const response=await http.get('/findings/'+row.id+'/detail')
   viewRecord.value=response.data.data
   viewVisible.value=true
   viewDetailsHtml.value=await buildDetailHTML(viewRecord.value.details)
 }catch(e){msg.error(e.response?.data?.detail||'加载漏洞详情失败')}
}
function editFromDetails(){
 const record=viewRecord.value
 if(!record)return
 viewVisible.value=false
 openEdit(record)
}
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
 form.value={title:row.title,severity:row.severity,status:row.status,workflow_state:row.workflow_state||'待分配',project:row.project||'',entity:row.entity||'',asset_name:row.asset_name||'',da_no:row.da_no||'',testing_type:row.testing_type||'',network:row.network||'',source_status:row.source_status||'',it_owner:row.it_owner||'',business_owner:row.business_owner||'',open_date:row.open_date||'',closed_date:row.closed_date||'',aging_day:row.aging_day||'',original_severity:row.original_severity||'',cvss_version:row.cvss_version||'',cvss_score:row.cvss_score||'',cvss_vector:row.cvss_vector||'',closed_on_retest_number:row.closed_on_retest_number||'',cwe_title:row.cwe_title||'',description:row.description||'',recommendation:row.recommendation||'',remark:row.remark||'',details:row.details||''}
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
   msg.success('保存成功');editVisible.value=false;await load();await loadOverview()
 }catch(e){msg.error(e.response?.data?.detail||e.message)}
 finally{saving.value=false}
}
async function remove(row){
 if(!confirm('确认删除审计漏洞 #'+row.id+'「'+row.title+'」？此操作不可恢复。'))return
 try{await http.delete('/findings/'+row.id);msg.success('已删除');if(items.value.length===1&&page.value>1)page.value--;await load();await loadOverview()}
 catch(e){msg.error(e.response?.data?.detail||e.message)}
}
onMounted(refreshAll)
</script>
<style scoped>
.audit-shell{background:#fff;min-height:calc(100vh - 55px);padding:27px 27px 42px;box-sizing:border-box;color:#424242}
.vuln-tab{border-bottom:3px solid #505050;margin-bottom:19px;height:44px;display:flex;align-items:flex-start}
.vuln-tab span{display:inline-block;background:#52565a;color:#fff;padding:8px 20px;border-radius:5px 5px 0 0;font-size:16px;box-shadow:0 2px 7px #ccc}
.search-panel{border:1px solid #e5e5e5;border-radius:12px;display:flex;flex-wrap:wrap;align-items:center;gap:14px;padding:18px 22px;margin:0 15px 25px;box-shadow:0 3px 12px #0000000d}
.search-panel label{font-size:14px;font-weight:700;color:#303030}
.search-button,.export-button{background:#ffe000!important;border-color:#ffe000!important;color:#222!important;font-weight:700!important;min-width:108px}
.statistics-panel{display:flex;align-items:center;gap:25px;flex-wrap:wrap;border:1px solid #e5e5e5;border-radius:12px;margin:0 45px 38px;padding:21px 25px;box-shadow:0 4px 12px #00000009}
.statistics-panel h2{font-size:20px;color:#5a5a5a;margin:0;white-space:nowrap;padding-right:25px;border-right:1px solid #ddd}
.stats-icon{font-size:23px;margin-right:12px}
.stats-tiles{display:flex;gap:12px;flex-wrap:wrap}
.severity-tile{background:#fff;border:1px solid #e4e4e4;border-radius:8px;padding:13px 18px;display:flex;align-items:center;gap:13px;cursor:pointer}
.severity-tile strong{font-size:28px}.severity-tile span{font-size:14px;font-weight:700;color:#606060}
.high,.critical{color:#b80000}.medium{color:#c78a00}.low{color:#4b9c38}.unknown{color:#777}
.details-panel{border:1px solid #e3e3e3;border-radius:12px;padding:20px 28px 26px;margin:0 15px;background:#fff}
.details-header{background:#858585;color:white;border-radius:9px 9px 0 0;padding:13px 18px;display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap}
.details-header h2{font-size:21px;font-weight:750;color:#fff;margin:0}
.header-actions{display:flex;gap:9px;align-items:center;flex-wrap:wrap}
.vuln-table :deep(.n-data-table-th){background:#e2e2e2!important;color:#2e2e2e!important;font-size:14px;font-weight:600!important}
.vuln-table :deep(.n-data-table-td){padding-top:16px!important;padding-bottom:16px!important;vertical-align:top!important;font-size:13px}
.vuln-table :deep(.n-data-table-tr:nth-child(even) .n-data-table-td){background:#fafafa}
.finding-name{overflow-wrap:anywhere}.pager{display:flex;align-items:center;justify-content:flex-end;gap:18px;margin-top:20px}
.details-wrap{width:100%}.detail-editor{min-height:190px;max-height:380px;overflow-y:auto;padding:12px 15px;border:1px solid #d9d9d9;border-radius:6px;outline:none;line-height:1.65;overflow-wrap:anywhere}
.detail-editor:focus{border-color:#2080f0}.detail-editor :deep(img){display:block;max-width:100%;height:auto;margin:12px 0;border-radius:4px}
@media(max-width:1100px){.audit-shell{padding:16px}.statistics-panel{margin:0 10px 26px}.details-panel{margin:0;padding:12px}.search-panel{margin:0 0 20px}}

.finding-dialog{background:#fff;display:flex;flex-direction:column;width:min(1190px,94vw);max-height:90vh;overflow:hidden;box-shadow:0 8px 25px rgba(0,0,0,.15);border-radius:5px}
.finding-dialog-head{height:62px;box-sizing:border-box;background:#faf9f8;border-bottom:1px solid #d2d2d2;display:flex;align-items:center;justify-content:center;position:relative;flex-shrink:0;color:#171717;font-size:23px;font-weight:500}
.detail-close{position:absolute;right:15px;top:8px;font-size:38px;color:#aaa;background:none;border:0;cursor:pointer}
.detail-close:hover{color:#444}
.finding-dialog-body{padding:26px 28px;overflow-y:auto;min-height:0}
.finding-section{border:1px solid #ddd;border-radius:9px;background:#fafafa;padding:24px 25px 28px;margin-bottom:24px}
.finding-section h3{font-size:21px;font-weight:700;color:#333;border-bottom:1px solid #ddd;padding:0 0 18px;margin:0 0 21px}
.detail-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:23px 28px}
.detail-field.wide{grid-column:1/-1}
.detail-field{min-width:0}
.detail-field span{font-weight:700;color:#747474;font-size:16px}
.detail-field p{font-size:19px;margin:7px 0 0;line-height:1.48;color:#292929;white-space:pre-wrap;overflow-wrap:anywhere}
.detail-rich{font-size:15px;line-height:1.8;overflow-wrap:anywhere}
.detail-rich :deep(img){display:block;max-width:100%;height:auto;margin:13px 0}
.detail-note{white-space:pre-wrap;line-height:1.7}
.finding-dialog-footer{display:flex;justify-content:flex-end;align-items:center;gap:12px;padding:14px 30px;border-top:1px solid #ddd;background:#fff;flex-shrink:0}
@media(max-width:650px){.finding-dialog{width:96vw;max-height:94vh}.finding-dialog-body{padding:14px}.finding-section{padding:16px}.detail-grid{grid-template-columns:1fr}.detail-field.wide{grid-column:auto}.finding-dialog-head{font-size:20px}}
.ey-extra-actions{display:flex;justify-content:flex-end;align-items:center;gap:8px;padding:10px 12px;background:#f9f9f9;border-left:1px solid #eee;border-right:1px solid #eee}.ey-extra-caption{font-size:12px;color:#888;margin-right:6px}
</style>