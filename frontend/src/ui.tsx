import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
export function Button({className,...props}:ButtonHTMLAttributes<HTMLButtonElement>){return <button className={twMerge(clsx('button',className))} {...props}/>;}
export function Modal({title,children,onClose}:{title:string;children:ReactNode;onClose:()=>void}){return <Dialog.Root open onOpenChange={v=>{if(!v)onClose();}}><Dialog.Portal><Dialog.Overlay className="modal-overlay"/><Dialog.Content className="modal"><div className="modal-title"><Dialog.Title>{title}</Dialog.Title><Dialog.Close className="icon-button" aria-label="Close"><X size={20}/></Dialog.Close></div><Dialog.Description className="sr-only">Enter the required details and save your changes.</Dialog.Description>{children}</Dialog.Content></Dialog.Portal></Dialog.Root>;}
