import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createWebHistory } from 'vue-router'
import { create, NConfigProvider, NMessageProvider } from 'naive-ui'
import App from './App.vue'
import Login from './views/Login.vue'
import Vulnerabilities from './views/Vulnerabilities.vue'
import ArticlePush from './views/ArticlePush.vue'
import Sources from './views/Sources.vue'
import PushSettings from './views/PushSettings.vue'
import AISettings from './views/AISettings.vue'
import SkillSettings from './views/SkillSettings.vue'
import RunRecords from './views/RunRecords.vue'
import Dashboard from './views/Dashboard.vue'
import MSOCLogs from './views/MSOCLogs.vue'
import MSOCPushSettings from './views/MSOCPushSettings.vue'
import MailTasks from './views/MailTasks.vue'
import EmailSettings from './views/EmailSettings.vue'
import MDESettings from './views/MDESettings.vue'
import MDEHunting from './views/MDEHunting.vue'
import MDECveLookup from './views/MDECveLookup.vue'
import Inventory from './views/Inventory.vue'
import ManagedVulnerabilities from './views/ManagedVulnerabilities.vue'
import VulnerabilitySLA from './views/VulnerabilitySLA.vue'
import AuditAssets from './views/AuditAssets.vue'
import WafBlock from './views/WafBlock.vue'
import WafPushSettings from './views/WafPushSettings.vue'
const router = createRouter({history:createWebHistory(),routes:[
{path:'/login',component:Login},
{path:'/',redirect:'/dashboard'},
{path:'/dashboard',component:Dashboard},
{path:'/vulnerabilities',component:Vulnerabilities},
{path:'/article-push',component:ArticlePush},
{path:'/sources',component:Sources},
{path:'/run-records',component:RunRecords},
{path:'/push-settings',component:PushSettings},
{path:'/ai-settings',component:AISettings},
{path:'/skill-settings',component:SkillSettings},
{path:'/msoc-logs',component:MSOCLogs},
{path:'/msoc-receipts',component:()=>import('./views/MSOCReceipts.vue')},
{path:'/msoc-push-settings',component:MSOCPushSettings},
{path:'/mail-tasks',component:MailTasks},
{path:'/managed-vulnerabilities',component:ManagedVulnerabilities},
{path:'/vulnerability-sla',component:VulnerabilitySLA},
{path:'/audit-assets',component:AuditAssets},
{path:'/scan-records',component:()=>import('./views/ScanRecords.vue')},
{path:'/scan-history',redirect:'/scan-records?history=1'},
{path:'/scan-dedup',redirect:'/scan-records?dedup=1'},
{path:'/waf-block',component:WafBlock},
{path:'/waf-push-settings',component:WafPushSettings},
{path:'/email-settings',component:EmailSettings},
{path:'/mde-settings',component:MDESettings},
{path:'/mde-hunting',component:MDEHunting},
{path:'/mde-cve-lookup',component:MDECveLookup},
{path:'/mde-assets',redirect:'/inventory/raw'},
{path:'/inventory/rules',component:()=>import('./views/InventoryRules.vue')},
...['assets','raw','events','pending'].map(view=>({path:'/inventory/'+view,component:Inventory,props:{view}})),
{path:'/mail-templates',redirect:'/mail-tasks'}
]})
router.beforeEach(to=>{if(to.path!='/login'&&!localStorage.getItem('token'))return '/login'})
createApp(App).use(createPinia()).use(router).mount('#app')
