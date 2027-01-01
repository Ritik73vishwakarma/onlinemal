(function () {
  'use strict';
  var PAGE_CACHE = 'online-dukaan-pages-v3', modal = null, statusBar = null;
  function buildUi() {
    if (document.getElementById('odOfflineUi')) return;
    var style = document.createElement('style');
    style.textContent = '#odOfflineStatus{position:fixed;z-index:9998;top:0;left:0;right:0;padding:7px 12px;text-align:center;font:600 12px/1.4 Arial,sans-serif;background:#b45309;color:#fff;display:none}#odOfflineModal{position:fixed;inset:0;z-index:10000;display:none;align-items:center;justify-content:center;padding:20px;background:rgba(2,6,23,.72);backdrop-filter:blur(5px)}#odOfflineModal .od-card{width:min(100%,360px);padding:24px;border:1px solid #334155;border-radius:20px;background:#111827;color:#f8fafc;box-shadow:0 20px 60px rgba(0,0,0,.4);text-align:center;font-family:Arial,sans-serif}#odOfflineModal .od-icon{font-size:34px;margin-bottom:10px}#odOfflineModal h2{margin:0 0 9px;font-size:21px}#odOfflineModal p{margin:0 0 20px;color:#cbd5e1;line-height:1.55;font-size:14px}#odOfflineModal button{border:0;border-radius:10px;padding:11px 18px;background:#6366f1;color:white;font-weight:700;font-size:14px;cursor:pointer}#odOfflineModal button.od-close{margin-left:8px;background:#273449}';
    document.head.appendChild(style);
    statusBar = document.createElement('div'); statusBar.id = 'odOfflineStatus'; statusBar.textContent = '● Offline — Saved pages are available; online actions are paused.'; document.body.appendChild(statusBar);
    modal = document.createElement('div'); modal.id = 'odOfflineModal'; modal.setAttribute('role','dialog'); modal.setAttribute('aria-modal','true'); modal.setAttribute('aria-labelledby','odOfflineTitle');
    modal.innerHTML = '<div class="od-card"><div class="od-icon">🌐</div><h2 id="odOfflineTitle">Internet Required</h2><p>This feature needs an internet connection. Connect to the internet and try again.</p><button type="button" id="odTryAgain">Try Again</button><button type="button" class="od-close" id="odClose">Close</button></div>';
    document.body.appendChild(modal);
    document.getElementById('odClose').addEventListener('click', hideModal);
    document.getElementById('odTryAgain').addEventListener('click', function(){ if(navigator.onLine){hideModal();location.reload();}else{showModal();} });
    modal.addEventListener('click', function(e){if(e.target===modal)hideModal();});
  }
  function showModal(){if(!modal)buildUi();modal.style.display='flex';}
  function hideModal(){if(modal)modal.style.display='none';}
  function updateStatus(){if(statusBar)statusBar.style.display=navigator.onLine?'none':'block';}
  function warmNavigationPages(){
    if(!navigator.onLine)return;
    Array.from(document.querySelectorAll('.nav-scroll a[href]')).forEach(function(link){
      var target;try{target=new URL(link.href,location.href);}catch(e){return;}
      if(target.origin!==location.origin||target.pathname==='/logout')return;
      fetch(target.href,{method:'GET',credentials:'same-origin',headers:{'Accept':'text/html'}}).catch(function(){});
    });
  }
  function clearPrivatePageCache(){return ('caches' in window)?caches.delete(PAGE_CACHE):Promise.resolve();}
  document.addEventListener('submit',function(event){var form=event.target;if(!(form instanceof HTMLFormElement))return;if((form.method||'get').toLowerCase()==='get')return;if(!navigator.onLine&&!form.hasAttribute('data-allow-offline')){event.preventDefault();showModal();}},true);
  document.addEventListener('click',function(event){var link=event.target.closest&&event.target.closest('a[href]');if(!link)return;var target;try{target=new URL(link.href,location.href);}catch(e){return;}if(!navigator.onLine&&(target.origin!==location.origin||target.pathname==='/logout')){event.preventDefault();showModal();return;}if(target.origin===location.origin&&target.pathname==='/logout'&&navigator.onLine){event.preventDefault();clearPrivatePageCache().finally(function(){location.href=link.href;});}},true);
  var nativeFetch=window.fetch.bind(window);
  window.fetch=function(input,init){var requestUrl=typeof input==='string'?input:(input&&input.url)||'',method=((init&&init.method)||(input&&input.method)||'GET').toUpperCase(),isApi=false;try{var parsed=new URL(requestUrl,location.href);isApi=parsed.origin!==location.origin||parsed.pathname.startsWith('/api/');}catch(e){}if(!navigator.onLine&&(isApi||method!=='GET')){showModal();return Promise.reject(new TypeError('Internet connection required'));}return nativeFetch(input,init).catch(function(error){if(!navigator.onLine&&(isApi||method!=='GET'))showModal();throw error;});};
  window.addEventListener('online',function(){updateStatus();hideModal();});window.addEventListener('offline',updateStatus);
  buildUi();updateStatus();window.addEventListener('load',warmNavigationPages);
})();