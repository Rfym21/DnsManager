export function BrandMark(){
  return <img className="brand-mark" src="/logo.svg" width={32} height={32} alt=""/>;
}

export function Brand(){
  return <>
    <BrandMark/>
    <span className="brand-name"><strong>DNS</strong> Manager</span>
  </>;
}
