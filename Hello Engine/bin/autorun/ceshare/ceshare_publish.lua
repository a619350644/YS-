local function isWindowVisible(winhandle)
  return executeCodeLocal('IsWindowVisible',winhandle)~=0
end

local function getBaseParentFromWindowHandle(winhandle)
  local i=0
  local last=winhandle

  while winhandle and (winhandle~=0) and (i<10000) do
    last=winhandle
    winhandle=getWindow(winhandle, GW_HWNDOWNER)
    i=i+1
  end;

  return last
end

function ceshare.getProcessTitle(pid)
  local w=getWindow(getForegroundWindow(), GW_HWNDFIRST)

  local bases={}

  while w and (w~=0) do
    if getWindowProcessID(w)==pid then
      if isWindowVisible(w) then
        local h=getBaseParentFromWindowHandle(w)
        local c=getWindowCaption(h)
        if isWindowVisible(h) and (c~='') then
          bases[h]=c
        end
      end
    end
    w=getWindow(w,GW_HWNDNEXT)
  end


  for h,n in pairs(bases) do
    return n --just hope for the best...
  end
end

function ceshare.getCurrentProcessTitle()
  return ceshare.getProcessTitle(getOpenedProcessID())
end



function ceshare.Delete(entry)
  if entry then
    if messageDialog(translate('Are you sure you wish to delete this table?'),mtWarning,mbYes,mbNo)==mrYes then
      local r=ceshare.QueryXURL('DeleteTable.php','id='..entry.ID)  
      if r then
        if ceshare.helloBrowserFrm and ceshare.helloBrowserFrm.Visible then
          ceshare.CheckForhellosClick()
        end
        
        if ceshare.UpdateOrNewFrm and ceshare.UpdateOrNewFrm.Visible then
          ceshare.PublishhelloClick()
        end      
        showMessage(translate('Table successfuly deleted')) --meanie
      end
    end
  end
end

function ceshare.Publishhello(data,title,processname, headermd5, versionindependent, description, public, fullfilehash, secondarymodulename, secondaryfullfilehashmd5, url)


  local parameters=''
   
  if (processname==nil) or (processname=='') then
    ceshare.showError(translate('processname is empty'))
    return  
  end
  
  if (title==nil) or (title=='') then
    ceshare.showError(translate('title is empty'))
    return  
  end

  if (data==nil) or (data=='') then
    ceshare.showError(translate('data is empty'))
    return
  end
  
  if (description==nil) or (description=='') then
    ceshare.showError(translate('description is empty'))
    return
  end
  


  parameters='data='..ceshare.url_encode(data)
  parameters=parameters..'&title='..ceshare.url_encode(title)
  parameters=parameters..'&processname='..ceshare.url_encode(processname);
  parameters=parameters..'&description='..ceshare.url_encode(description)   
  if headermd5~=nil then parameters=parameters..'&headermd5='..ceshare.url_encode(headermd5) end    
  if public~=nil then parameters=parameters..'&public='..ceshare.url_encode(public) end  
  if versionindependent~=nil then parameters=parameters..'&versionindependent='..ceshare.url_encode(versionindependent) end
  if fullfilehash~=nil then parameters=parameters..'&fullfilehash='..ceshare.url_encode(fullfilehash) end
  if secondarymodulename~=nil then parameters=parameters..'&secondarymodulename='..ceshare.url_encode(secondarymodulename) end
  if secondaryfullfilehashmd5~=nil then parameters=parameters..'&secondaryfullfilehashmd5='..ceshare.url_encode(secondaryfullfilehashmd5) end
  if url~=nil then parameters=parameters..'&url='..ceshare.url_encode(url) end
 
  if isKeyPressed(VK_CONTROL)==false then  --control lets you get a new script if needed
    local secondaryIdentifierCode=ceshare.secondaryIdentifierCode.Value[processname:lower()]
    if secondaryIdentifierCode and secondaryIdentifierCode~='' then
      local value,param=loadstring(secondaryIdentifierCode)()
      if value and param then
        parameters=parameters..'&secondaryidentifier='..ceshare.url_encode(param)
      end
    end
  end    
  
 
  local r=ceshare.QueryXURL('PublishTable.php',parameters)
  
  if r then
    showMessage(translate('Thank you, your table has been published'));
    return true
  end
end

function ceshare.Updatehello(id,data,title,headermd5, versionindependent, description, public, fullfilehash, secondarymodulename, secondaryfullfilehashmd5, url)
  local parameters=''
  
  if id==nil then
    ceshare.showError(translate('No id given'))
    return
  end
    
  if (title==nil) or (title=='') then
    ceshare.showError(translate('title is empty'))
    return  
  end

  if (data==nil) or (data=='') then
    ceshare.showError(translate('data is empty'))
    return
  end
  
  if (description==nil) or (description=='') then
    ceshare.showError(translate('description is empty'))
    return
  end
  
  if ceshare.LoggedIn==nil then
    if not ceshare.spawnLoginDialog() then 
      return
    end
  end
  

  parameters=parameters..'id='..id
  parameters=parameters..'&data='..ceshare.url_encode(data)
  parameters=parameters..'&title='..ceshare.url_encode(title)
  parameters=parameters..'&description='..ceshare.url_encode(description)   
  if headermd5~=nil then parameters=parameters..'&headermd5='..ceshare.url_encode(headermd5) end    
  if public~=nil then parameters=parameters..'&public='..ceshare.url_encode(public) end  
  if versionindependent~=nil then parameters=parameters..'&versionindependent='..ceshare.url_encode(versionindependent) end
  if fullfilehash~=nil then parameters=parameters..'&fullfilehash='..ceshare.url_encode(fullfilehash) end
  if secondarymodulename~=nil then parameters=parameters..'&secondarymodulename='..ceshare.url_encode(secondarymodulename) end
  if secondaryfullfilehashmd5~=nil then parameters=parameters..'&secondaryfullfilehashmd5='..ceshare.url_encode(secondaryfullfilehashmd5) end
  if url~=nil then parameters=parameters..'&url='..ceshare.url_encode(url) end
  
  
  local r=ceshare.QueryXURL('EditTable.php',parameters)
  
  if r then
    showMessage(translate('Thank you, your table has been updated'));
    return true
  end

end

function ceshare.PublishhelloClick(sender, helloinfo) 
  local loggedin=ceshare.LoggedIn or false
  --if not logged in, log in now
  if not loggedin then
    if not ceshare.spawnLoginDialog() then 
      return
    end
  end
  
  if helloinfo then
    ceshare.publishOrUpdate(helloinfo)  
    return    
  end
  
  --spawn a window that shows all tables with this processname that the current user has modify rights to
 
  if ceshare.UpdateOrNewFrm==nil then
    local f=createFormFromFile(ceshare.formpath..'UpdateOrNew.FRM') 
    
    f.AutoSize=true
    f.AutoSize=false
    
    local h=f.lvhellos.Canvas.getTextHeight('XXX')*10
    local hdelta=h-f.lvhellos.Height
    
    if hdelta>0 then
      f.height=f.height+hdelta      
    end
    
    local headerwidth=0
    local i
    for i=0,f.lvhellos.Columns.Count-1 do
      local w=f.lvhellos.Columns[i].Width
      local neededw=f.Canvas.getTextWidth(' '..f.lvhellos.Columns[i].Caption..' ')
      if w<neededw then
        f.lvhellos.Columns[i].Autosize=false
        f.lvhellos.Columns[i].Width=neededw
        w=neededw
      end
      headerwidth=headerwidth+w    
      
    end
    f.ClientWidth=headerwidth+10
    
    f.lvhellos.OnDblClick=function(s)
      f.btnChoose.doClick()
    end
    
    f.rbUpdate.OnChange=function(s)
      f.lvhellos.Enabled=s.Checked
      f.btnChoose.Caption=translate('Update table')
    end
    
    f.rbPublish.OnChange=function(s)      
      f.btnChoose.Caption=translate('Publish new table')
    end    
   
    f.btnChoose.OnClick=function(s)
      local helloinfo
      
      if f.rbUpdate.checked then
        local itemindex=f.lvhellos.ItemIndex
            
        if itemindex==-1 and f.rbUpdate.checked then
          messageDialog(translate('Please select a hellotable to update'), mtError, mbOK);
          return
        end
        
        if itemindex<#ceshare.CurrentUpdateQuery then
          helloinfo=ceshare.CurrentUpdateQuery[itemindex+1]                
          ceshare.publishOrUpdate(helloinfo)          
        else
          messageDialog(translate('Invalid background update query list'), mtError, mbOK);
        end
      else
        ceshare.publishOrUpdate()
      end     
      
      
      f.hide()
    end;

    
    ceshare.UpdateOrNewFrm=f
  end;
  
  
  
  --get the table list of entries the user can change
  
  ceshare.CurrentUpdateQuery=ceshare.QueryCurrentProcess(true)
  ceshare.UpdateOrNewFrm.rbUpdate.checked=true
  ceshare.UpdateOrNewFrm.rbUpdate.OnChange(ceshare.UpdateOrNewFrm.rbUpdate)
  
  
  if ceshare.CurrentUpdateQuery==nil or #ceshare.CurrentUpdateQuery==0 then
    --skip to publish instantly
    ceshare.UpdateOrNewFrm.rbPublish.Checked=true
    ceshare.UpdateOrNewFrm.btnChoose.doClick()
  else
    ceshare.UpdateOrNewFrm.lvhellos.clear()
    local i
    for i=1,#ceshare.CurrentUpdateQuery do 
      local li=ceshare.UpdateOrNewFrm.lvhellos.Items.add()
      li.Caption=ceshare.CurrentUpdateQuery[i].Title
      local owner=ceshare.CurrentUpdateQuery[i].Owner
      local editor=ceshare.CurrentUpdateQuery[i].LastEditor
      if editor==owner then 
        li.SubItems.add(owner)
      else
        li.SubItems.add(editor..' (owner:'..owner..')')
      end
      
      if ceshare.CurrentUpdateQuery[i].Public then
        li.SubItems.add('     yes     ')
      else
        li.SubItems.add('     ')
      end
      
      if ceshare.CurrentUpdateQuery[i].VersionIndependent then
        li.SubItems.add('      yes      ')
      else
        li.SubItems.add('             ')
      end 

      if ceshare.CurrentUpdateQuery[i].Signed then
        li.SubItems.add('     yes     ')
      else    
        li.SubItems.add('           ')  --signed
      end
      
      if (ceshare.LoadedTable) and (ceshare.LoadedTable.ID==ceshare.CurrentUpdateQuery[i].ID) then
        --select the table if a table was loaded and you have access to update
        li.Selected=true
        ceshare.UpdateOrNewFrm.lvhellos.ItemIndex=li.Index
      end         
    end
    ceshare.UpdateOrNewFrm.show()    
  end
  
end

function ceshare.publishOrUpdate(helloinfo) --helloinfo is a set if an update
  if ceshare.PublishhelloFrm==nil then
    ceshare.PublishhelloFrm=createFormFromFile(ceshare.formpath..'Publishhello.frm')    
    --configure base state and add events
    
    
    ceshare.PublishhelloFrm.cbVersionIndependent.OnChange=function(s)
      ceshare.PublishhelloFrm.lblHeaderMD5Text.visible=true --not s.Checked
      ceshare.PublishhelloFrm.lblHeaderMD5.visible=true --not s.Checked
      ceshare.PublishhelloFrm.pnlFullFileHash.visible=not s.Checked
      ceshare.PublishhelloFrm.cbUseSecondaryModule.visible=not s.checked
      if s.checked then      
        ceshare.PublishhelloFrm.cbUseSecondaryModule.checked=false
        ceshare.PublishhelloFrm.cbNeedsFullFileHash.checked=false      
      end
    end
    
    
    
    ceshare.PublishhelloFrm.cbNeedsFullFileHash.OnChange=function(s)
      local ml=enumModules()
      ceshare.PublishhelloFrm.lblFullHeaderMD5Text.visible=s.Checked
      ceshare.PublishhelloFrm.lblFullHeaderMD5.visible=s.Checked
      ceshare.PublishhelloFrm.lblFullHeaderMD5.Caption=md5file(ml[1].PathToFile)
    end
    
    ceshare.PublishhelloFrm.cbUseSecondaryModule.OnChange=function(s)
      --when the 'Use secondary module' checkbox is ticked
      ceshare.PublishhelloFrm.lblModulename.visible=s.checked
      ceshare.PublishhelloFrm.cbModuleName.visible=s.checked      
      ceshare.PublishhelloFrm.pnlModuleFullHash.visible=s.checked
    end
    
    ceshare.PublishhelloFrm.cbModuleNeedsFullFileHash.OnChange=function(s)
      ceshare.PublishhelloFrm.lblFullModuleHeaderMD5Text.visible=s.checked
      ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.visible=s.checked
      
      if s.checked then
        ceshare.PublishhelloFrm.cbModuleName.OnChange(s)
      end
    end
    
    ceshare.PublishhelloFrm.cbModuleName.OnChange=function(s)
      if ceshare.PublishhelloFrm.cbModuleNeedsFullFileHash.Checked then      
        if ceshare.PublishhelloFrm.cbModuleName.Text=='' then
          ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.caption='<Select a module>'
        else
          local ml=enumModules()
          for i=1,#ml do
            if ml[i].Name:lower()==ceshare.PublishhelloFrm.cbModuleName.Text:lower() then
              ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.caption=md5file(ml[i].PathToFile)
              ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.Font.Color=ceshare.PublishhelloFrm.cbModuleNeedsFullFileHash.Font.Color            
              ceshare.PublishhelloFrm.cbModuleName.Font.Color=ceshare.PublishhelloFrm.cbModuleNeedsFullFileHash.Font.Color            
              return
            end
          end

          ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.Caption='<Module not found>'
          ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.Font.Color=0x0000ff
          ceshare.PublishhelloFrm.cbModuleName.Font.Color=0x0000ff    
        end 
      end      
       
    end
    
    
    
    ceshare.PublishhelloFrm.btnCancel.OnClick=function(s)
      ceshare.PublishhelloFrm.close()    
    end
   
    ceshare.PublishhelloFrm.lblHeaderMD5Text.visible=false
    ceshare.PublishhelloFrm.lblHeaderMD5.visible=false
    ceshare.PublishhelloFrm.pnlFullFileHash.visible=false    
    ceshare.PublishhelloFrm.lblFullHeaderMD5Text.visible=false
    ceshare.PublishhelloFrm.lblFullHeaderMD5.visible=false

    ceshare.PublishhelloFrm.lblModulename.visible=false
    ceshare.PublishhelloFrm.cbModuleName.visible=false

    ceshare.PublishhelloFrm.pnlModuleFullHash.visible=false
    ceshare.PublishhelloFrm.lblFullModuleHeaderMD5Text.visible=false
    ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.visible=false    

    ceshare.PublishhelloFrm.cbPublic.checked=false

    ceshare.Position='poScreenCenter'
    
    --position and size saving
    ceshare.PublishhelloFrm.OnDestroy=function(s)
      ceshare.settings.Value['PublishhelloFrm.x']=s.left
      ceshare.settings.Value['PublishhelloFrm.y']=s.top
      ceshare.settings.Value['PublishhelloFrm.width']=s.width
      ceshare.settings.Value['PublishhelloFrm.height']=s.height
    end
    
    
    local newx=ceshare.settings.Value['PublishhelloFrm.x']
    local newy=ceshare.settings.Value['PublishhelloFrm.y']
    local newwidth=ceshare.settings.Value['PublishhelloFrm.width']
    local newheight=ceshare.settings.Value['PublishhelloFrm.height']
    
    if (newwidth~='') or (newheight~='') then
      ceshare.PublishhelloFrm.AutoSize=false
    end
    
    if newx~='' then ceshare.PublishhelloFrm.Left=newx end
    if newy~='' then ceshare.PublishhelloFrm.Top=newy end
    if newwidth~='' then ceshare.PublishhelloFrm.Width=newwidth end
    if newheight~='' then ceshare.PublishhelloFrm.Height=newheight end    
    
    ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.caption=''
    ceshare.PublishhelloFrm.lblFullHeaderMD5.Caption=''
  end
  
  ceshare.PublishhelloFrm.btnPublish.OnClick=function(sender)   
    if ceshare.PublishhelloFrm.cbUseSecondaryModule.Checked then
      if ceshare.PublishhelloFrm.cbModuleName.Text=='' then
        messageDialog('Missing module',mtError,mbOK)
        return
      end    
    end
    
    if (AddressList.Count==0) and 
       (getApplication().AdvancedOptions.CodeList2.Items.Count==0) and
       (getApplication().Comments.Memo1.Lines.Count==0) then
      if messageDialog(translate('This looks like an empty table. Are you sure?'),mtWarning,mbYes,mbNo)~=mrYes then return end
    end

    if ceshare.PublishhelloFrm.cbPublic.Enabled and ceshare.PublishhelloFrm.cbPublic.Checked then
      if messageDialog(translate('Are you sure you wish to let \'Everyone\' overwrite your table in the ceshare system ?'),mtWarning,mbYes,mbNo)~=mrYes then return end
    end
       
    local temptablepath=ceshare.path..'temptable.ct'
    saveTable(temptablepath)
    
    if MainForm.miSignTable.Visible then
      if messageDialog(translate('Do you wish to sign this table?'),mtConfirmation,mbYes,mbNo)==mrYes then
        local r,msg=signTable(ceshare.path..'temptable.ct')
        if not r then
          messageDialog(msg,mtError,mbOK)
          return
        end
      end
    end    
    
    local s=createStringList()
    s.loadFromFile(temptablepath)
    
        
    local fullfilehash,secondarymodulename,secondaryfullfilehash
    
    if ceshare.PublishhelloFrm.cbNeedsFullFileHash.Checked then
      fullfilehash=ceshare.PublishhelloFrm.lblFullHeaderMD5.Caption
    end
    
    if ceshare.PublishhelloFrm.cbUseSecondaryModule.Checked then
      secondarymodulename=ceshare.PublishhelloFrm.cbModuleName.Text 
      secondaryfullfilehash=ceshare.PublishhelloFrm.lblFullModuleHeaderMD5.caption
    end
    

    

    if helloinfo then
      if ceshare.Updatehello(helloinfo.ID,
                            s.Text, --data
                            ceshare.PublishhelloFrm.edtTitle.Text,                              
                            ceshare.PublishhelloFrm.lblHeaderMD5.Caption, --headermd5
                            ceshare.PublishhelloFrm.cbVersionIndependent.checked, --versionindependent
                            ceshare.PublishhelloFrm.mDescription.Lines.Text, --description
                            ceshare.PublishhelloFrm.cbPublic.Checked,                                
                            fullfilehash,
                            secondarymodulename,
                            secondaryfullfilehash,
                            ceshare.PublishhelloFrm.edtURL.Text
                            ) then
        ceshare.PublishhelloFrm.close() 
      end          
    else
      if ceshare.Publishhello(s.Text, --data
                            ceshare.PublishhelloFrm.edtTitle.Text,
                            ceshare.PublishhelloFrm.edtProcessName.Text, --processname
                            ceshare.PublishhelloFrm.lblHeaderMD5.Caption, --headermd5
                            ceshare.PublishhelloFrm.cbVersionIndependent.checked, --versionindependent
                            ceshare.PublishhelloFrm.mDescription.Lines.Text, --description
                            ceshare.PublishhelloFrm.cbPublic.Checked,                                
                            fullfilehash,
                            secondarymodulename,
                            secondaryfullfilehash,
                            ceshare.PublishhelloFrm.edtURL.Text
                            ) then
        ceshare.PublishhelloFrm.close()                            
      end
    end
       
    s.destroy()
  
  end      

  
  
  --fill in header and processname
  local headermd5
  headermd5=ceshare.getCurrentProcessHeaderMD5()
  
  local ml=enumModules()
  
  ceshare.PublishhelloFrm.cbModuleName.Items.clear()
  for i=1,#ml do    
    ceshare.PublishhelloFrm.cbModuleName.Items.add(ml[i].Name)
  end


      
  if helloinfo then
    ceshare.PublishhelloFrm.Caption=translate('Update table')
    ceshare.PublishhelloFrm.edtTitle.Text=helloinfo.Title
    
    if helloinfo.public then
      ceshare.PublishhelloFrm.cbPublic.checked=true
      ceshare.PublishhelloFrm.cbPublic.enabled=false
    else
      ceshare.PublishhelloFrm.cbPublic.checked=false
      ceshare.PublishhelloFrm.cbPublic.enabled=true    
    end    
  else
    ceshare.PublishhelloFrm.cbPublic.checked=false
    ceshare.PublishhelloFrm.cbPublic.enabled=true
  
    ceshare.PublishhelloFrm.Caption=translate('Publish new table')
    local pt=ceshare.getCurrentProcessTitle()
    if pt then
      ceshare.PublishhelloFrm.edtTitle.Text=pt
    end
  end

  ceshare.PublishhelloFrm.edtProcessName.text=process
  ceshare.PublishhelloFrm.edtProcessName.Enabled=helloinfo==nil
  ceshare.PublishhelloFrm.cbPublic.Enabled=(helloinfo==nil) or (helloinfo.Public==false)
  if helloinfo then
    ceshare.PublishhelloFrm.mDescription.Lines.Text=helloinfo.Description
    ceshare.PublishhelloFrm.cbVersionIndependent.Checked=helloinfo.VersionIndependent
    ceshare.PublishhelloFrm.cbPublic.Checked=helloinfo.Public
    
    ceshare.PublishhelloFrm.cbNeedsFullFileHash.Checked=(helloinfo.FullFileHash~=nil) and (helloinfo.FullFileHash~='')
    ceshare.PublishhelloFrm.cbUseSecondaryModule.Checked=(helloinfo.SecondaryModuleName~=nil) and (helloinfo.SecondaryModuleName~='')
    ceshare.PublishhelloFrm.cbModuleName.Text=helloinfo.SecondaryModuleName     
    ceshare.PublishhelloFrm.cbModuleName.OnChange(ceshare.PublishhelloFrm.cbModuleName)
    
    ceshare.PublishhelloFrm.cbVersionIndependent.Checked=helloinfo.VersionIndependent
   
  end
  ceshare.PublishhelloFrm.cbVersionIndependent.OnChange(ceshare.PublishhelloFrm.cbVersionIndependent)  
 
  if headermd5==nil then
    ceshare.PublishhelloFrm.lblHeaderMD5.Caption=''
    ceshare.PublishhelloFrm.cbNeedsFullFileHash.enabled=false    
  else
    ceshare.PublishhelloFrm.lblHeaderMD5.Caption=headermd5
    ceshare.PublishhelloFrm.cbNeedsFullFileHash.enabled=true
  end

  ceshare.PublishhelloFrm.show() --clicking publish will do the rest
end
