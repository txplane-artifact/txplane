#!/usr/bin/env python3
"""Keep private symbols only; retain Cargo's original codegen/metadata arguments."""
import os,sys
compiler=sys.argv[1];args=sys.argv[2:];out=[];i=0
while i<len(args):
 if args[i]=='-C'and i+1<len(args)and args[i+1]in('link-arg=-Wl,--strip-all','strip=symbols','strip=debuginfo'):
  i+=2;continue
 out.append(args[i]);i+=1
os.execvp(compiler,[compiler,*out])
